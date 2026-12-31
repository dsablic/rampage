# Known limits

What rampage does not do, or does only partly, as of 1.9.0. The
[comparison with Ghidra, IDA and REA](comparison.md) sets these against other tools, and the
[stability policy](stability.md) says which areas are *experimental*.

## Hosts

| Host | Status |
| --- | --- |
| macOS on Apple silicon | Tested; the primary development host. |
| macOS on Intel | Untested. It should build from source, but no one has run the test suite on it. |
| Linux x64 (Ubuntu 24.04) | Supported: CI builds and tests the whole workspace; the desktop UI is untested there. |
| Linux ARM64 (Ubuntu 24.04) | Supported: CI builds and tests the whole workspace on a native ARM64 runner; the desktop UI is untested there. |
| Windows | Not supported as a host in 1.0; planned for 1.x. |

Prebuilt archives cover macOS on Apple silicon, Linux x64 and Linux ARM64 only; other hosts build from source, see
[getting started](getting-started.md#what-you-need) for the prerequisites.

## Decompilation and safety

- **A few very large functions need more than the worker's 30 seconds or 1 GiB** and fail with an error that says
  which. `function decompile` takes higher limits (`--timeout-ms`, `--memory-mib`); the MCP server's are fixed.
- **The worker is optional, and without it decompilation runs in-process.** rampage decompiles in a supervised
  `rampage-worker` process when it finds one: `RAMPAGE_WORKER`, or `rampage-worker` beside `rampage`. When it
  finds none, `decompile` runs Ghidra's native decompiler inside the `rampage` process itself, without the
  worker's time, memory and output limits. The MCP server warns on stderr at startup when it has no worker, and
  every `decompile` result names where it ran in its `decompiler` field (`supervised` or `in-process`). Start the
  server with `--require-worker` (or use the CLI's `decompile --isolated`) to refuse to decompile without the
  worker instead. A worker built from other sources than `rampage` (decompiler, specifications or worker code, or
  another version) refuses every request (rebuild or reinstall the two together); it never falls back to
  in-process.
- **Worker supervision is not an OS sandbox.** It bounds time, memory and output. Analyse hostile files in a VM or
  container if you need isolation.
- **Decompiled C is not proof** that the recovered program is correct. Results report their recovery issues.
- **Parameter types from use are guesses from one function.** A parameter read at a constant offset beyond its
  first byte is shown as a pointer to a synthesized `astruct_<entry>_<register>`; an `int *` read at `p[0]` and
  `p[1]` is shown the same way, and the structure holds only the fields that function touches
  ([type propagation](type-propagation.md#parameter-types-from-a-functions-own-use)).
- **Callee prototypes are derived only for plain integer callees.** A callee that reaches an indirect call or jump (a
  switch table too), a system call, more than 64 functions, a float or vector parameter, varargs or type hints is left
  as Ghidra recovers it. A call to one still gets the register arguments its own code, or a function it passes them on
  to unchanged, reads before any other call. An argument is left out rather than guessed: a value the caller computed
  for something else, where the callee reads the register on some paths only; a parameter the callee reads only where
  another path has given it a value of the callee's own (`if (c) b = 5; use(b);`), which a local variable that is not
  always set looks like; a register the callee saves whole to its frame as a variadic function does, that is, with all
  later ones (ARM, MIPS, RISC-V) or without using a later one directly (elsewhere), so optional arguments are missing,
  and so is a last pointer parameter kept in memory; all that Ghidra did not find itself at a call where the callee
  skips a register (alignment before a `long long` or, with soft floats, a `double`; an unused parameter); a `double` in
  a hard-float ARM register, of which Ghidra shows a half at most (`(float4)level`); an argument on the stack that the
  first decompilation does not show, unless the callee's own code reads it (a register's own value stored there only
  where it is read on every path, and none the callee only passes on); and everything in images with MSVC vtables.
  Functions of more than 16,384 raw p-code operations are not searched, nor are callees of more than 8,192 read, nor the
  `switch` cases of callees of more than 1,024; a `WARNING` comment above the code says when that, a failure or the time
  limit left the search undone (batch results, which carry no text, do not). Firmware, or a static executable without
  Linux system calls that rampage knows, does not say which system it is for, so `open` there may show a mode its flags do not call for, and a static `open` or `fcntl`
  known only by its symbol, not identified as the library's, may show leftover registers as optional arguments.
  Nothing at all is looked up in a callee of more than 65,536: its callers show that `WARNING`, too.
  Whether a function that a jump at the end leads to returns something is not looked for in one of more than 16,384
  operations either: the jumping function shows as `void`, with a `WARNING`.
  Decompiling a function whose calls miss arguments takes about twice as long, since it is done again with them. A
  parameter its function never reads, and no callee reads, stays missing: callers' arguments are not used as evidence
  ([type propagation](type-propagation.md#parameter-types-from-callees)).
- **System calls are known for Linux only**, and not everywhere there: MIPS n32 programs, ARM's old ABI (`svc` with a
  number) and calls through the vDSO read as before, an instruction without effects or a call through a pointer. A
  static program that does not say it is for Linux counts as such if it calls `exit_group`, or four different calls
  and none unknown (one on MIPS). A number that comes from the caller, memory or arithmetic the constant tracking does
  not follow shows as `sys_call(number,…)`. An optional argument that the function only passes on is missing.
- **A tail call shows as a call only where the target is known to be a function**: something calls it, it has a name
  that is not a split part's (`.cold`), or it has none and starts by making a frame (AArch64, x86, x86-64; elsewhere by
  saving the return address). In a stripped image any other function that is only ever jumped to is still shown as part
  of each function that jumps to it. The jump must also leave with the stack pointer the function was entered with: it
  is followed through copies and constant offsets only, so after a computed one (a frame restored from memory or
  aligned) the target's code is shown instead. A conditional jump that is not the last operation of its instruction is
  not turned into a call. Where discovery splits one large function into pieces (see Thumb-1 `bl` below), the jumps
  between the pieces can show as calls.
- **A function others only tail-call** is discovered in stripped 32-bit ARM and MIPS32 images when every way there is an
  unconditional jump, its code starts as a function's can, and it saves the return address, lies past the start of
  another function, or follows a short function with only literals and padding between. On other processors it is
  discovered where two functions jump to it, else its code stays part of the one that does. The target of a jump in
  an A32 `switch` whose cases are branches is taken for a function only when it saves the return address.
- **A function nothing refers to** is discovered in 32-bit ARM and MIPS32 images in the gaps between the others: from the end of
  known code on, past literals and padding, as long as what follows reads whole as a function that does nothing one's
  entry may not. The search of a gap ends at the first code or data that does not, so functions behind it stay missed,
  as do one that only jumps to another nobody has found, one with an unresolved `switch` that does not save the return
  address, and a lone `bx lr` that is not 4-byte aligned. Assembly's shared tails and dead code can show as functions.
  On other processors only Xtensa firmware is searched for unreferenced functions, by their prologues.
- **`pop {pc}` in Thumb always shows as a return**, even where the popped word is one the function pushed to jump to.
- **Shared class types need `recover_classes` with `apply`, and come from direct calls and RTTI vtables.** It
  groups parameters passed unchanged to a direct callee and the `this` of methods one class's vtable lists; without
  RTTI, a class reached only through vtables or function pointers stays per function. Without RTTI a base and a
  derived class linked by a call share one structure; with it they stay apart, and a derived class takes its
  base's pointer fields only under single inheritance (a virtual base, not at offset 0, is not told apart). Classes without RTTI, those whose names hold template arguments, operators
  or anonymous namespaces, and the smaller of two groups one name would fit are named `aclass_<entry>_<register>`; fields are typed as pointers, pointers to a class (only when their value is passed to a
  grouped parameter, so rarely: 13 of 3,298 on the eval), the vtable pointer, and floats or doubles where a member's
  decompilation reads or writes the field as one (and none as a pointer), but not as integers or nested
  structures, and the class size
  comes from scalar `operator new` only where the allocator is named and called for the class's objects (rare in
  code with its own allocators), otherwise from the furthest field; a decompilation
  that ran past five seconds, or over 1,000 instructions, gives no evidence
  ([type propagation](type-propagation.md#shared-class-types)).
- **String literals need a reference to the string's first byte.** A constant reads as a string literal only
  where it is the address of a NUL-terminated string (UTF-8, tabs and line breaks allowed, two characters or more,
  at most 4,096 bytes) that some instruction references at its first byte, in read-only memory (a Raw image's
  copied RAM regions read by name instead). A string reached only at an offset, through a computed address, or in
  a headered image's writable data stays an address, and UTF-16 strings are not covered. Constant data whose first
  field is a short string (a `.rodata` table of `{"on", 1}` entries) reads as that string. A Go image registers
  none, so a program that embeds a C-shared Go library loses its C strings' literals too. A string passed where a
  prototype callee inference derived says integer reads with a cast, `f((uint4)"text")`, only at its first byte,
  and only where the image's constants may be addresses (not in one based at zero, a PIE or a shared library
  among them, where `usleep(5000)` could equal a string's address); a prototype you or a library gave keeps the
  integer.
- **Float prototypes need a known float convention.** C library functions that take or return floats get no prototype in
  soft-float MIPS, PowerPC and RISC-V files, in MIPS files that do not say which they are, and in raw ARM images; the
  call site alone decides there, and can leave an argument out. Functions called `exp`, `log`, `logb`, `logf`,
  `remainder`, `round` or `trunc` get theirs only when known to be the library's (an import, for one), as programs use
  these names for functions of their own.
- **A call that does not return can still show what lies behind it.** In a stripped image a callee that leaves through a
  saved context (`_Unwind_Resume`, `longjmp`) is not proven to never return. Decompiled C ends at a call of one that
  identification named, or behind which a loaded constant or the certain start of another function (a name, or a
  prologue that saves the return address) lies; at a call with more of the caller's own code behind it, such as a second
  landing pad, it goes on, and that can read as a loop. Discovery and the call graphs do not use what a single call shows.
- **Library prototypes need identification applied.** A stripped binary's `strlen` gets its prototype only after
  `identify_functions` with `apply` names it; decompiling never identifies on its own
  ([type propagation](type-propagation.md#library-prototypes-from-identification)).
- Only MSP430, AVR8 and Cortex-M decompile among the Raw processor profiles; the others disassemble only.

## Analysis

- `search` runs under work budgets. Reference search decodes only the blocks that hold a matching reference, and
  wildcard byte patterns scan for their longest fixed run first, so both complete on a 26 MB stripped Go binary;
  a wildcard pattern whose fixed runs are short or common still covers less of a large image than an exact
  search, and a stopped search says so. On 32-bit ARM and Thumb an immediate search matches only constants
  loaded from a literal pool or built by a MOVW/MOVT pair in one block (`loaded_constant`), so its total is always
  a lower bound; see [search](search.md). An instruction search stops at 1,000,000 instructions (about 4 MB of
  ARM code; a `field` search at 8,000,000 or 40 s) and gives `resume_at` to continue in another call; one call does
  not scan a larger image whole. A `field` search's `value_unknown` candidates are the first 100 by address (fewer
  when long names pass about 14 KB), on the first page only, and not ranked. The
  `data_words` an immediate search with no instruction hit lists are aligned words only, values of at least 0x100
  and not all ones, and only after a finished instruction scan.
- `search` `field` mode does not track the base register: every function using the offset from any register
  (except the stack pointer and PC) is listed, so unrelated structures with a field at the same offset come too,
  and a member of an embedded sub-object is found at the sub-object's offset plus its own only where the code
  addresses it from the outer object. 32-bit ARM and AArch64 read the rendering (immediate offsets only); x86 and
  MIPS read typed memory operands without an index register; other architectures give a lower bound. Not matched:
  the second word of a pair (`ldrd`, `ldp` at offset + 4 or + 8), register-offset forms, `ldm`/`stm`/`push`/`pop`,
  and a field written through a pointer loaded from it. Frame-pointer locals and arguments (x86 `[rbp - 8]`,
  `[ebp + 8]`; ARM `[r11, #-8]`; Thumb `[r7, #8]`) can appear; AArch64 `x29` and MIPS `$gp` bases are skipped.
  Read/write comes from the mnemonic (x86: the destination of a move is written, of arithmetic or an exchange read
  and written, of a compare, `div` or one-operand `mul` read). A `value` filter keeps a store only when the
  instructions before it in its block fix the stored constant (no value carried across blocks, from an argument
  or through memory); the rest are counted, not listed, and a target without p-code refuses the filter. A value
  set by an earlier conditional instruction (`movne r3, #1; strne r3, [r0]`) is not known, nor which word of a
  pair or store-multiple lies at the offset (those stores are counted as unknown).
- `function_summary`'s brief (its default) lists direct calls only (indirect ones are counted), strings at the
  addresses the function references (a string built from immediates is not one), and as `constants` only
  immediates of at least 0x100 that are no address in the image, so small flags and masks are left out; `notable`
  instructions are chosen by mnemonic. `decompile` with a list of addresses (at most 16 a call) decompiles up to
  four functions in each of up to four supervised worker processes at once (each worker under its own memory limit,
  so four take up to four times one's memory), one after another in-process (one engine);
  functions decompiled past the result budget are not returned (the next call finds them in the store). After 60
  seconds it starts no further function and names the rest in `next`, but a function already being decompiled runs
  to its own limit, and cancelling the MCP request does not stop it. `declarations: false` drops only the block of
  declarations Ghidra prints at the top of the body; a body whose first lines it cannot tell for declarations keeps
  them.
- `function_graph` `reach_depth` follows direct calls, tail jumps, calls through import slots and calls through
  `this`'s vtable in methods of known vtables only: a virtual call on another object (one a constructor just built,
  a member, a parameter), a call through a secondary vtable and function pointers are not followed, so the reach
  is a lower bound; `import_summary` says so (`complete: false`) when it sees such a call or a taken function
  address in the subtree (at most 500,000 instructions are searched for them), or data the code refers to that holds a
  function's address (one level: not data behind a pointer in that data). `this` is followed through register copies in address order, so a copy made on one branch only
  can still be taken for it. Each virtual call reaches the slot in every table that holds the calling method,
  which can include classes whose objects never reach it; `virtual: "own_class"` keeps to the root's own class,
  judged from RTTI base names (a table without RTTI bases counts as own, and with `own_class` or a named vtable a
  function reached by a direct call that is a method of another class has its virtual calls left out). In a
  stripped image a pure-virtual stub is recognised only as a target at different slot indices across tables, so an
  abstract base with a single pure-virtual slot is followed to the stub, and a method folded with another at a
  different slot is taken for a stub (its overrides are followed instead). A method returning a class by value takes the return
  slot first and `this` second (x86-64 rsi, or rdx in a PE; 32-bit ARM r1), and its virtual calls are not found.
  MSVC x64 control-flow guard calls through `__guard_dispatch_icall_fptr` with the slot loaded into rax are
  followed; the `__guard_check_icall_fptr` form (check, then `call rax`) is not.
- `xrefs` `data_references` compare whole pointers: an address stored as an offset from the table or the image base
  (relative vtables, ObjC and Swift metadata, exception tables), split, scaled, unaligned or encrypted is not found,
  nor one the program writes at run time. In an image without relocations for its pointers an aligned number that
  happens to equal an entry counts (`evidence: word_value`), and a real pointer inside a stretch that looks like
  text or compressed data does not (the note names it). Without relocations, a pointer in code counts
  only when discovered code reads it, beside another function pointer, under a data symbol, or in a record of addresses
  and small numbers that code refers to; any other is named as not proven. A record code reaches only through an
  indexed absolute address (x86 `[table + rax*8]`) has no such reference, since those are not recorded.
  Neither has one named only by another record or by code discovery did not reach. Where discovery decoded data of a
  stripped image as code, a table word can show as the code reference of such an instruction.
  In an ELF without section headers and a Raw image, whose code and data are not told apart, code that discovery did
  not reach is read as data. Unwind and exception tables, and sections that are neither data nor code, are never
  searched, and Android's packed relocations are not decoded (the note says so).
- In an image linked at a low address a function's address is a plausible number, and constants in instructions are not
  taken for addresses. Without relocations, a function pointer below 0x10000 with no other function pointer within four
  words (a lone callback beside a period or flags) is named as not proven, not counted; so are the entries of a vector
  table in an ELF not marked as M-profile. Numbers that equal two functions side by side still count.
- `read_data` `points_to` follows one level and shows words, not fields by width: give the record a type
  (`apply_data_type`) for those. Without relocations, a number of 0x10000 or more that equals a known address still
  reads as a pointer.
- `xrefs` call `args` are read from the call's block; an argument the block sets by a register copy is followed back
  through copies, earlier in the block and into dominating blocks no other path between writes, to a constant or to
  `from` (a parameter or call result). A value computed by anything but a copy or constant, a conditional write, a
  write to part of the register (`s17` of `d8`, `bh` of `rbx`), a caller-saved register across a call, a block over
  1024 instructions, and functions over 4096 blocks or with jumps in from elsewhere stop it, and stack arguments are
  never listed. Callee-saved registers are the ABI's (32-bit ARM r4-r11, s16-s31 and d8-d15; AArch64 x19-x28 and
  d8-d15; x86-64 rbx, rbp, r12-r15, plus rsi, rdi and xmm6-15 in a PE; MIPS s0-s7; RISC-V s1-s11; PowerPC r14-r31).
  32-bit ARM lists VFP argument registers only for an ELF whose header flags the hard-float ABI (not from
  `.ARM.attributes`). `class_evidence` `getters` and `setters` match one load or store followed by a return;
  `calls_slots` reads the first 12 instructions of each slot.
- Apple's ARM64 convention passes a variadic call's optional arguments on the stack. They are shown where the last argument
  register holds a format string known to the analysis; a call without one (`open` with a mode, `execl`), or whose format
  comes from `gettext`, shows the arguments in registers only. So does one after an `alloca`, where the stack pointer is
  not known: the arguments are stored in lines of their own before the call.
- On other systems the format string says which registers and stack slots hold arguments on x86, x86-64 (not Windows),
  ARM64, 32-bit ARM, MIPS o32 and n64, RISC-V, PowerPC, SPARC and m68k, where the function called is known to take one,
  or, on all but x86-64, ARM64 and 32-bit PowerPC, where all it asks for is there. Else, and with a `long double` other
  than on 32-bit ARM and MIPS o32, the convention decides, which may leave out an argument or show one too many. A
  double in 32-bit ARM code for iOS is taken to be aligned, which it is not.
- What a function returns, where its own code does not say, comes from its callers. A function that stores its result
  too reads as `void` if no caller reads it, or if only pointers lead to it. A second register (`rdx`, `x1`, `r1`) that
  only holds what some computation left there still reads as half of a wider result in that case, and the real second
  half of a result is not shown where every caller uses the first alone. Not on Windows x64.
- Decompiled 32-bit ARM prototypes Ghidra recovers (not set by a signature) list core-register parameters before VFP
  ones (`this, name, block, float, float`). The true order of mixed integer and float parameters is not in the code, so
  a function taking a float before an integer shows the float later. ELFs whose floats travel in core registers get
  Ghidra's model for that; such values are recovered as integers unless a prototype types them. In an ELF whose header
  declares the hard-float ABI, a parameter or argument in a VFP argument register that nothing else types is shown as a
  float, though the code may pass a vector or an integer's bits there; softfp code (no such flag, s-registers only
  scratch) and raw images (Cortex-M firmware with an FPU included: nothing says which ABI it was built for) keep those
  values untyped. A float or double result a function also stores is returned (`float4`, `float8`) only when the code
  after a direct call reads `s0` or `d0` before writing it or passes it on to a function that takes it; that of a
  function called only through pointers, and two floats in `s0` and `s1` (`float _Complex`), still read as `void`. So
  does, without such a caller, a call's result returned after other work (`x = f(p); p->n = 1; return x;`). If no
  caller reads the second of two floats, the result shows as the first; a structure of two doubles always does. Of
  the `double` parameters in float registers, one that the code only reads half of shows as a float, one whose halves
  are used apart (under a condition, on an FPU without doubles) as two, and a ninth on the stack is missing from calls.
  Where a function uses both `s0` and the wider register over it, a call's result can show as `extraout_s0`. A callee
  that ignores one of its float registers still lists it (s4 among s0-s6).
- `search` field mode's `class` visits the vtable's slot targets and the functions referencing the vtable: a
  constructor inlined into another function, and methods reached only through a base class's table, are not visited.
  `list_strings` `refs` counts references to a string's first byte; references into it are `tail_references`, and
  a string reached only through a pointer table in data still shows the table's references.
  `fs_list` `read` `contains` matches plain fragments (no patterns); a directory reads only the files directly in
  it, at most 64 (`files_more` counts the rest, `subdirectories_not_read` the directories left out, all of them with `limit: 0`).
- `read_data`'s `runtime_writers` (on zero-fill bytes, and on initialised writable data with its
  `initial_value_note`) come from recorded references into the window; a store through a pointer
  computed at run time (an index, a pointer passed in) is not listed, and a stored value is given only when the
  instructions before the store in its block fix it (a value set in an earlier block or passed in is not).
- MIPS: the global pointer is the image's `_gp` (or the GOT plus 0x7ff0), one per image; multi-GOT objects
  (very large shared libraries with several GOTs) resolve only through their primary GOT. `$t9` is known only in
  runs that start at a function's entry, so `disassemble` from an arbitrary address shows no GOT references a
  function's prologue sets up. MIPS16e code is decoded only in a 32-bit ELF whose header marks it
  (`EF_MIPS_ARCH_ASE_M16`, as every OpenWrt MIPS16e program's does): a Raw MIPS image, or a file whose header does
  not say so, is read as MIPS32 only, and 64-bit MIPS16e instructions are not decoded. microMIPS is not decoded at
  all, and MIPS64 has no Raw profile. An ELF whose header marks microMIPS, or MIPS16e on MIPS64, gets a
  `binary_info` warning and a `list_functions` note saying so; there `jalx` calls into the other instruction set are
  kept as calls whose target is not followed, and symbols, exports or entries at addresses that are not 4-byte
  aligned (the ISA bit) seed no function. In MIPS16e code, `addiu rx, $pc, imm` and `lw rx, imm($pc)` are shown with
  their encoded offsets. MIPS16e functions reached only through data are found from tables of at least four distinct odd
  code pointers (busybox's applet table) and from odd pointers the code forms or loads; a lone pointer stored in
  data is not followed, and a pointer to the end of a string (an empty string merged into another) can still seed a
  short false function in read-only data (3 of about 1,450 starts in OpenWrt's `busybox`). A function that only spins
  (`j .`) is not inferred to never return, so a decompiled caller can run on into the data after its last call
  (`halt_baddata`). Constant search on MIPS matches typed immediates and `lui` pairs completed in one block
  (`loaded_constant`); other sequences are not matched. `integrity_checks` takes a 16-bit CRC polynomial immediate as
  evidence only in a function that also shifts by one bit and XORs, so a table-driven CRC-16 without a table in the
  image is not found. Switch tables are followed when an unsigned range check (`sltiu`/`sltu` with `beqz`/`bnez`, or
  `beq`/`bne` against `$zero`; MIPS16e `sltiu` with `bteqz`/`btnez`) bounds the index and the scaled index, table address and entry load reach the `jr`
  through registers: absolute word tables, `.gpword` tables added to `$gp`, and MIPS16e halfword tables relative to
  themselves, whose entries carry the ISA bit. The facts carry across a function's blocks, but not through memory or
  across calls (on 64-bit MIPS both, where the memory is the stack frame), and other range checks (a signed compare, a bound loaded from memory, a branch-likely `beqzl`/`bnezl`,
  MIPS16e `beqz`/`bnez` on a flag copied out of `$t8`) leave the switch unresolved.
  Case code that calls through a copy of the global pointer made before the dispatch (MIPS16e `move $v1, $gp`) has
  no references to its callees, and a helper that cases reach only by a tail jump (`j f`) is taken for part of the
  switch's function. MIPS16e code copies the
  global pointer into a callee-saved register (`move $s0, $gp`); that copy stays known in the function's later blocks
  past `restore` and past a load through it into itself (`lw $s0, %call16(f)($s0)`) when the next read of the register
  is the call through it, so GOT calls in blocks discovery decodes after an epilogue are references to their imports.
  When such a load is followed by any other read (the register now holds data), later blocks no longer take it for the
  global pointer, even where another path still holds it there.
- On SPARC, m68k, PowerPC, z/Architecture and RISC-V a `switch` is followed where an unsigned comparison with a constant
  (`cmp` and `bgu`; `cmp.l` and `bcs`, or `cmpi.l` and `bhi`; `cmplwi` and `bgt`; `clfi` and `jh`; `bltu`) bounds the
  index, or on SPARC, m68k, PowerPC, z/Architecture and RISC-V its low byte alone where that is what the code goes on
  with, and the table's address, index and entry reach the jump through registers. The body of a SPARC import stub,
  which the dynamic linker rewrites, reads as a trap. A mask of up to seven bits (`rldic r, r, 2, 59`) bounds the index
  as well; a table whose compiler proved the range from what the function assigns has no bound here.
- ELF files without section headers (OpenWrt strips every program with `sstrip`) have their dynamic symbols,
  imports, exports and import slots read through `PT_DYNAMIC`. The symbol count comes from `DT_MIPS_SYMTABNO`,
  `DT_HASH` or `DT_GNU_HASH`; a file with none of them lists no dynamic symbols (the count is not guessed), and on
  64-bit MIPS import slots come only from the GOT, not from relocations. Without sections, `.MIPS.stubs` lazy-binding
  stubs stay unnamed and symbols of the static symbol table are gone. Functions reached only through function
  pointers in relocated data are not seeded on any architecture (except MIPS16e pointer tables, above, the data of
  Cortex-M ELF files, below, and the slots of C++ vtables RTTI names, on every ELF and Mach-O image, a slot with the
  Thumb bit as Thumb code unless a function symbol outside the Thumb ranges covers it; past one or two zero words
  (pure virtual or imported methods, not yet relocated) a table's slots are read only up to the next vtable header or
  typeinfo reference, for seeding: their slot numbers are not kept and `class_evidence` lists only the slots before the zero word; on
  32-bit ARM, code in an undiscovered gap that loads such a vtable's address point from a literal pool is seeded
  at the `push {…, lr}` it follows, when that push follows a branch, return, padding, pool or discovered code,
  straight-line code runs from it to the load, no earlier branch in the gap targets it and no `.ARM.exidx` range
  of one function holds it: a constructor reached only indirectly; leaf constructors without a `push`, PIC loads
  (`ldr` then `add rN, pc`) and other architectures are not; the starts it finds are explored on top of the
  finished discovery, together with the functions their code touches, and only when that could differ from
  discovering everything again does discovery run a second time: a mode the new code gives an address the rest
  decoded in the other mode, mode assignments that cycle, a callee newly inferred never to return that an
  untouched function reaches, a function inferred never to return whose paths change, or a shared tail left with
  one jumper);
  `DT_INIT`, `DT_FINI`, the init and fini arrays and musl's MIPS `_start_c` are.
  Without sections nothing marks which part of the R-X segment is code, so its strings are found as in a Raw image:
  NUL-terminated runs that overlap no instruction discovery decoded (a run of 16 or more characters is kept
  anyway). ELF records the libraries it needs (`DT_NEEDED`), not which one defines each import, so reports name an
  import's library as "one of" them unless only one is needed.
- Cortex-M ELF files (marked M-profile by their build attributes): functions that only data names are seeded. An aligned
  odd word that leads into code counts when it lies in an init or fini array; or when its target opens with
  `push {…, lr}`, follows a boundary (the end of other code, a literal pool, padding) and no branch just before it leads
  there; or, for a function that opens otherwise, when the target follows a boundary, runs to a return, a tail call or a
  loop on itself, reads no callee-saved register it has not saved and pops nothing it did not push. A function of that
  last kind named by one lone word is seeded only from 0x10000 up, where no small constant reaches; below, and for data
  in the same stretch of code as its target (a switch's table), it needs a table: three or more such targets at one
  stride of up to 16 words, all of them passing. So in an image linked at 0 a leaf that a single record or literal names
  is still missed, as are the functions without a `push` of a table that holds one pointer failing the test. Even
  words (pointers without the Thumb bit), other 32-bit ARM ELF files and functions only assembly or a computed address
  reaches are not covered.
- In a stripped 32-bit ARM library the unnamed code after an exported Thumb function, up to the next exported one, is
  taken for Thumb if that one is Thumb too. An A32 function there is read as A32 when a `blx` calls it, or a pointer
  names it and its first two instructions look like compiled A32.
- Thumb-1 far jumps (`bl` used as a jump, which reaches further than `b`'s 2 KiB) are told from calls by the code at
  the target, in ELF files whose build attributes name a Thumb-1 architecture and in Raw images without 32-bit pushes.
  A target that touches nothing its function saved (a trap block) still reads as a call to a function. An assembly
  routine that takes arguments in `r4` to `r11` without saving them, called from more than 1,900 bytes away, reads as
  a jump target. A Thumb-1 switch is followed where a compare bounds its index; of helpers that dispatch one, only
  libgcc's `__gnu_thumb1_case_*` are known, by their exact code, not those of other compilers
  (`__ARM_common_switch8`).
- 32-bit ARM ELF `.ARM.exidx`: every range with an `.ARM.extab` entry of its own starts a function, whatever its
  personality (the loader's `function_starts` still admit only the compact ones), and a constant or formed address
  pointing strictly inside such a range is not taken for a function start (it is a number, or a label inside the
  one function the range holds). Exception landing pads are not explored: a function called only from cleanup code
  that only the LSDA names (`__cxa_end_cleanup` in a static C++ runtime) is missed, where before a constant that
  happened to point at the pad could seed it. A start a branch or call reaches strictly inside such a range is
  still kept (a noreturn call's fall-through, or a branch from misdecoded code).
- A call that falls through onto a word its own function loads (a literal pool) ends the path, and its callee is
  inferred never to return when, besides, no path through the callee returns; the caller is inferred only through
  that callee, never from the pool alone. A pool word loaded only by code explored after the call is not seen, a
  callee with any path that returns (or falls into data) is not inferred, and a function that only spins (`b .`) with
  no such caller is still not inferred. A Thumb-1 `bl` into code of its own function (already decoded, a branch
  target, or before a pool that follows the `bl`) is a far branch, as are those told by the code they lead to (above).
- `peripheral_map` `from` names blocks by SVD (after `import_svd`), by the Cortex-M core blocks, or by address: no
  vendor family memory maps are built in. Its walk per call stops at 6 calls deep or 256 functions (and a page's
  walks at 4096 functions together, the rest of its rows cut short with a note), does not enter imports or shared
  error and reset paths that never return (known by name, or inferred and called from 4 or more functions; each row
  names them, so a peripheral set up only on such a path is left out but not silently) and does not follow
  indirect calls. A row's `uses_string` is a string the callee itself references, chosen by how few functions use it:
  it can be a message rather than the module's name, and a callee whose strings are all common has none. `vectors` reads only a reset-time Cortex-M table found as
  `vector_table` finds one (a table built in RAM at run time is not listed), and groups only by handler address: a
  default handler is a shared `b .` loop, else a handler with 4 or more slots or a quarter of them, so distinct stubs
  that all call one crash routine name none.
- An x86 switch is not followed where a call lies between the load of its table's address into a register that calls
  may change and the jump: GCC does that when it knows that the callee leaves the register alone. Nor is, in 32-bit
  code, a switch over a whole byte without a comparison whose table holds offsets, or a computed `goto` whose index
  nothing bounds, as the 32-bit operation codes of Python's regular expressions. In x86-64 and AArch64 code such a table
  of offsets (Rust and Clang leave out the comparison where an enum has no other values) ends before the next address the
  program refers to or the first entry that leads out of the function, or with its section: data behind it that nothing
  refers to and that looks like an offset into the function counts as a case. The C says so ("No bound of this switch is
  known here"). The C of a function with hundreds of jumps through one table (Python's `_PyEval_EvalFrameDefault`) shows
  them as calls, though discovery follows them.
- 32-bit ARM switches are followed in the forms GCC and Clang write, where a comparison bounds the index: `tbb`/`tbh
  [pc, Rm]`, A32 `ldrls`/`ldrlo pc, [pc, Rm, lsl #2]` right after the comparison, and a table of words whose entry is
  loaded into `pc`, or added to the table's address and jumped to. So is a jump into a row of branches, one per case
  (`addls pc, pc, Rm, lsl #2`). The comparison may be with a register that holds a constant (`movw r2, #781; cmp r3,
  r2`). Tables of bytes or halfwords in A32 code are not followed; `inspect_jump_table` with a count still reads the
  inline ones. An odd literal names no Thumb function halfway into an instruction an explored function
  decoded as A32 (unless a `blx` calls it), but one that lands on an A32 instruction's first byte, or in code no
  function explored, can still seed a false Thumb function.
- The code a `__builtin_setjmp` resumes at belongs to its function, and the C reaches it through
  `if (__builtin_setjmp() != 0)`, on x86, ARM and MIPS. The C has the `if` behind the last store before the next call or
  branch, so that what is stored until then is there after resuming. Where a path without the setjmp also reaches that
  call, the `if` comes before the two meet, and a variable stored behind it reads as never set or as its old value.
  Where a MIPS call stores in its delay slot, arguments loaded before may be missing (`vm_catch_protect` of Debian's
  `mipsel` `libruby`). The buffer is not shown as an argument.
- Decompiling 32-bit ARM ELF folds loads from read-only mappings too, so a literal-pool float or address reads as
  its value; the same `mprotect` caveat applies.
- Decompiling MIPS position-independent code folds loads from read-only mappings, as on Cortex-M, besides the
  local GOT entries it marks read-only: Ghidra prints `.rodata` text as string literals only with that property,
  and one switch governs both. A program that writes its own read-only segment (through `mprotect`) would read as
  constants there.
- The MIPS32 Raw profiles (`MIPS:BE:32:default`, `MIPS:LE:32:default`) are experimental: no vector-table,
  pointer-table or scatter-load support, and the exception vectors at the base plus 0x200 and 0x380 are not seeded.
  Raw MIPS decompilation shows string arguments as addresses unless a callee prototype types them.
- The A/R-profile Raw profiles (`ARM:LE:32:v7`, starting in A32, and `ARM:LE:32:v8T`, starting in Thumb) are
  experimental: no scatter-load following and no `exact_entry` decompilation. Exception vectors are read only as A32
  `b`/`ldr pc` slots (not the Thumb vectors of `SCTLR.TE`, nor `mov pc`/`subs pc` forms); `bx`/`blx` through a
  register is followed only when the address is a constant the code loads. A start's state reaches the next known
  start, so an undiscovered A32 routine after Thumb code lists as Thumb until something calls it. `ARM:LE:32:v8T`
  has run on one Cortex-A firmware image and its own fixtures. i.MX 8M boot images (AArch64) are not A32.
- The Cortex-M Raw profile (`ARM:LE:32:Cortex`) is experimental. Its backed regions hold at most 64 MiB in all
  (a compressed primary region at most 8 MiB encoded), with up to 15 regions beside the primary one, listed by the
  analyst or mapped from the startup copies the reset-code follow finds. The base address is the analyst's
  assertion: `base_candidates` and `raw.base_check` suggest and check one, never set it. A-profile ARM code
  opens with `ARM:LE:32:v7` (A32) or `ARM:LE:32:v8T` (Thumb-2), not this profile. The 64 MiB cap
  (4 MiB before this release) bounds memory; analyses keep their own budgets (the base vote reads at most 1 Mi words,
  pointer-table and discovery caps), so on a large image they cover only what those budgets reach. A session keeps
  64 MiB of Raw input bytes, so one image of that size evicts every other Raw project. The Cortex-M profile warns
  when the reset path holds A/R-profile instructions, but A-profile Thumb-2 code still has no Raw profile.
- The `sysex` codec does not check per-message checksums, its `sysex` argument's fields are not spelled out in the
  MCP schema (file_layout's `sysex_stream` hint gives them), and a Raw `decode` cannot use it. IFF containers are
  walked at the top level only. DfuSe, IFF and SysEx structures are recognised at the start of a `file_layout`
  range only; `carve` finds DfuSe and IFF anywhere, but a SysEx run only at the file's start or right after an
  `F7` (a run behind a header is found by giving `file_layout` the range from its first `F0`). A DfuSe file over
  65 MiB is not opened or recognised by path (`carve` and `file_layout` still read it).
- The reset-code follow on Cortex-M models the integer Thumb instructions startup code uses. A call through an
  instruction it does not model (long multiplies, saturating and SIMD-within-register arithmetic, LDREX/STREX,
  SVC) or a branch on a peripheral's value is skipped, and a copy that call made is not mapped. Other Raw profiles
  have no reset-code follow.
- Xtensa (ESP32, ESP8266) is experimental. The decoder covers the core ISA with the windowed, loop, MUL/DIV,
  MIN/MAX, boolean and single-precision options; MAC16, the ESP32-S3's vector (PIE) instructions and FLIX bundles
  are rendered by opcode or refused, and big-endian Xtensa and the LITBASE option (literals addressed from a base
  register) are not decoded. ESP ROM functions are called by address and not named, and calls through
  `-mlongcalls` resolve only when the `l32r` and the `callx` are in one straight-line run. Discovery seeds windowed
  functions from `entry` prologues and call0 functions from a frame-allocating `addi a1, a1, -N` or from one pointer
  in data to code that follows the end of other code, so a call0 leaf that nothing names is missed. The
  decompiler uses Ghidra's Xtensa model, whose windowed calls go through its register fixups. It does not model zero-overhead loops: the body of a `loop`/`loopnez`/`loopgtz`
  reads as running once (a bitwise CRC's eight-step inner loop shows one step), so check such a function with
  `evaluate_function` or its listing. `evaluate_function` models windows and
  zero-overhead loops but not window overflow exceptions, so call chains deeper than the hardware's register file
  run as if the file were unlimited. ESP app images are read as the ESP8266 and ESP32/S2/S3 bootloaders load them:
  ESP8266 `0xEA` (rBoot, v2) images and encrypted flash are not decoded, and secure-boot signatures are not
  checked. `find_main` finds `app_main` only through ESP-IDF's `main_task` log lines. ESP8266 discovery finds fewer
  functions than ESP32 discovery: 95 to 98% of the global functions in the linker maps of three Tasmota builds and 97%
  of all functions of MicroPython, against over 99% on ESP32 builds. Nearly all that is left is named by nothing. A
  flash dump is read from flash 0x1000 only when it starts with an ESP32 or ESP32-S2 bootloader or its partition table
  at file 0x7000 points at application images 0x1000 bytes early; other dumps that start part-way into flash are read
  as if they started at flash 0.
- `find_main`'s static initializers come from ELF `DT_PREINIT_ARRAY`/`DT_INIT`/`.ctors`/`DT_INIT_ARRAY` (the
  sections when there is no dynamic section; relative relocations fill a position-independent image's slots) and
  Mach-O `__mod_init_func` (chained rebases followed) and `__init_offsets`, at most 4,096 entries a table (the rest
  counted). PE TLS callbacks, CRT initializer tables (`__xc_a`..`__xc_z`) and initializers registered at run time
  are not listed. Strings are those referenced by literal address in the function and its direct callees (at most
  64 functions, 64 strings); strings built from immediates show only in `decompile`, and the listed order within an
  initializer is code order, not proven execution order. An initializer with no discovered function is counted as
  not analysed.
- `capabilities` `device-shell-control` and `device-files` pair a runner or opener import with path strings; they
  do not show that the string reaches the call, and commands assembled at run time (`sprintf` then `system`) show
  only their constant parts. sysfs counts only under `/sys/class`, `/sys/bus`, `/sys/devices` (not
  `devices/system/cpu`), `/sys/block` and `/sys/firmware`.
- On Raw projects `find_main` models Cortex-M reset code, and finds a main that never returns, and MIPS reset
  code: it follows jumps taken before `$sp` is set (`b reset` over the exception vectors) and takes the first
  forward jump after it, or a kseg1-to-kseg0 jump, as the C entry; a C entry reached by a call is not found. On
  A/R-profile ARM it takes the entry's last unconditional call before an endless loop, or one that never returns
  (or the call whose result that one takes, `exit(main(...))`);
  an entry that jumps to its C code, or a main called before further unconditional calls, is not found. `decompile`
  with `exact_entry` takes Raw Cortex-M Thumb code but refuses other ARM code (A32, Thumb in ELF, PE or Mach-O);
  plain `decompile` takes any code address there.
- In a stripped ELF, functions only relocated data names are found on 32-bit ARM and MIPS32; other processors rely on
  `.eh_frame`, so hand-written AArch64 code without it, reached only through the global offset table, is not found.
  Neither are 64-bit MIPS ones, whose relocations are not read, MIPS16e ones, or a small function that jumps away
  through a register when its pointer lies in an unbroken run with a computed `goto`'s labels. An image that is not
  position-independent has no relocations to say which of its words are pointers.
- Without `.eh_frame`, functions nothing refers to are looked for in the gaps between the others on ARM, AArch64,
  MIPS, x86, x86-64, RISC-V and PowerPC only, and not past the first piece of code there that cannot be read as a
  whole: a `switch` rampage does not follow in a function without a frame, or a function that ends in a call rampage
  does not know never to return. C++ programs stripped of the table, which their exceptions need, lose the most: a tenth to half of the functions of one
  compiled without optimisation.
- In a 32-bit Windows program without symbols, functions only relocated words name are found too. Not found are those
  nothing refers to (code the linker kept with its object file, 2% of the functions of a program with the static C
  runtime), what only those call, a function without a frame reached only by a jump (listed as part of the one that
  jumps), and those of a program linked without base relocations (`/FIXED`), whose words nothing marks as pointers.
  The block of a `__finally` is listed as a function: the compiler calls it.
- Code that only a function pointer or a computed address reaches stays undiscovered on Raw Cortex-M unless a
  pointer table, data record or inferred CRC routine seeds it; `xrefs` to a function then finds no caller and its
  `notes` name any Thumb `bl` in undiscovered code that targets it. `lock_mechanisms` analyses only the functions
  its evidence selects (`coverage.functions_analyzed` of `functions_discovered`).
- A vector table the program builds in RAM at run time (VTOR set to memory with no bytes in the image) is read only
  when the bounded reset-code follow sees the stores that fill it; one filled later (by a driver registering its
  handlers, or by the code that loads the image) is not: `raw.scatter_load.vector_table_refused` says so, and its
  interrupt handlers are not seeded.
- The automatic pointer-table scan runs only on a sparse Raw discovery (under one function per 16 KiB, or bodies
  covering under a quarter of the code-like bytes); between a quarter and a half, `next` suggests
  `pointer_tables: true` instead. Firmware whose code runs at another address than the one mapped (copied to
  external RAM or a tightly coupled memory) is mapped there when the reset-code follow sees a copy or finds a copy
  table that lists one it saw; code copied any other way (a loop the follow does not reach with no table, an
  earlier boot stage, a boot ROM) stays sparse: the scan finds no table, and the note names the vector table's
  handlers outside the mapped regions; mapping that code (`regions`, or `from` on a record run) is up to the caller,
  and no base is guessed from where the handlers and literal-pool pointers would land. Copy-table entries no store
  was seen for map as code only when a reset-table handler or the jump lands in one, so code reached only by calls
  from other copies maps as writable RAM (discovery still follows it). Coverage leaves out fill runs and, for ARM
  profiles, 4 KiB chunks at least half 0x00/0xff that no discovered block starts in; data denser than that (compressed assets, fonts, text) still counts as unreached code unless a
  `regions` entry states its kind as `data`.
- Record files with more runs than the 16-region cap admits are merged across gaps of at most 256 KiB (zero-filled,
  reported in `raw.records`); runs further apart are refused, and a patch inside a filled gap cannot be exported
  in the original format. `load_records` reads one block-header stream format
  (16-byte headers whose bytes XOR to zero); other boot-stream layouts need flattening by hand. A stream's
  processor is not detected: a stream for a DSP or other non-ARM core is flagged only when its entry lies outside
  its own runs.
- Raw Cortex-M discovery's record pass and pointer-table scan stop at work budgets (1,000,000 record words and
  decodes; 2,000,000 decodes per region scanned), and say so in `raw.record_seeds.truncated` and
  `walk_budget_exhausted`; `find_main` and the starting points follow at most 50,000 startup instructions.
- An ARM code address with the Thumb bit set is read as Thumb only where the code is known to be Thumb (an
  M-profile image, a Thumb range, a mode discovery learned there, or a C++ vtable slot); elsewhere the odd address
  is used as given, with a note.
- A session finds the project of a Raw selector it opened before by the file's length, times and inode, without
  reading the file. A file changed less than two seconds ago, or named through a symlink, is read (and decoded) again
  on each call. So is every file in a new session or CLI run.
- An Intel HEX or S-record file opens by path alone only when its lowest record run starts with a Cortex-M vector
  table that checks out; any other processor needs the `raw` selector with its profile, and nothing is guessed.
- The MCP session target (a call without `path`) is per connection and kept in memory only: a new connection, or
  more than one opened binary, needs `path` again. File tools default `path` from it but never record one.
- `decode_file_range`'s `xz` decodes one stream with at most one BCJ or delta filter per block (a chain of filters
  is refused); `lzma` with an unknown size (all ones) needs its end marker, so a stream cut short by its container
  is refused as truncated. LZMA has no checksum: a stream with a stated size that decodes to it is not evidence
  alone, so `probe_compression` verifies one only at a supplied `expected_output_size`, and the `zImage` path
  decodes only kernels whose size is unknown. `carve` decodes a uImage payload only when its header names gzip or
  LZMA. zstd, bzip2 and Brotli streams are not decoded.
- Container records (the words before a compressed stream naming its length, decoded size, checksum and address)
  are reported by `probe_compression`, `decode_file_range`, `integrity_checks`, `file_layout` and `carve`; their roles
  are inferred from values. `carve` lists only records that verify, in the first 64 MiB, and outside containers it
  recognises; it and `file_layout` try the classic 4 KiB-ring LZSS, LZ4 blocks and streams with a header of their own,
  so another LZSS variant is left to `probe_compression`.
- An odd address formed into a Cortex-M image that does not start a printable NUL-terminated run is still taken
  as a Thumb code pointer; odd-aligned binary constants can become false function starts.
- Go string literal bounds come from code references and pointer-aligned static `{ptr, len}` headers in data
  that point into a printable region of the string blob. Code references win: a header may not run across a
  code-referenced start, and disagreeing header lengths give only a start. Not covered: literals that start with
  `\n` or a non-ASCII byte (the pointer must land on printable ASCII), and headers the program builds at run
  time. The scan stops after 256 MiB of data or 1,048,576 candidates, and `list_strings` notes then say some
  starts are missing. Such literals still end at the next referenced literal.
- Encrypted or packed code is detected, not unpacked: a stretch of code judged `likely_encrypted_or_packed` (see
  [triage](features.md#triage-and-detection)) is left out of function discovery, so a protected or packed binary
  lists only the functions in its clear code (a packer's stub included), and symbols, exports and function starts
  inside the stretch are counted, not analysed. `decompile` refuses there unless given `explore_encrypted=true`
  (CLI `--explore-encrypted`). The judgement needs both signals: high-entropy code on an architecture where nearly
  every byte sequence decodes (8-bit microcontrollers) is never judged, and runs under 8 KiB are not judged. The
  edges of a judged stretch are placed to within 512 bytes, so a little clear code next to it may be left out.
- The [persistent analysis store](mcp.md#persistent-analysis-store) (experimental, on by default in release
  builds) saves function discovery and decompiled functions only: strings, Go and DWARF type indexes, signature
  matches (`identify_functions`) and workflow results (`triage_report`, `integrity_checks`, `lock_mechanisms`) are
  recomputed in each process, and runtime captures are never stored. Invalidation after an edit is coarse: a
  comment or finding keeps every stored decompilation, but any other edit (a rename included) makes every stored
  decompilation of that binary miss, and each is decompiled again when next asked for. With
  `GHIDRA_INSTALL_DIR` set, decompilations are not stored. Entries are checksummed, not authenticated: the checksum
  is not a MAC, so anyone who can write the store file (mode 0600, so the user or root) can change what a later
  open or decompilation returns.
- Firmware filesystem images: vendor SquashFS variants, SquashFS 3.x, delta OTA payloads (they need the previous
  build), images compressed with legacy LZMA, LZ4 or lzop (gzip, xz, bzip2 and zstd are read, decompressed again by
  each call), ZIP members that are encrypted or use a method other than stored or deflate, UBIFS
  extended attributes and fscrypt-encrypted UBIFS content are not read; UBIFS HMAC authentication is not checked,
  and UBI eraseblock sizes must be powers of two from 4 KiB to 16 MiB. `carve` finds SquashFS, ext2/3/4, UBI,
  UBIFS, JFFS2, CramFS, Android sparse, OTA payload, cpio and tar images inside a container (pass the offset as
  `image_offset`), and TRX, device tree, MBR/GPT, FAT and UEFI containers, but not YAFFS2 (no checksum to tell it
  from data) or vendor headers (TP-Link, CFE, Seama, JBOOT). MBR and GPT disks are found only at 512-byte-aligned
  offsets with 512-byte sectors, FAT volumes only with the "FAT" type string in their boot sector, UBI images only
  with power-of-two erase blocks, and LZ4 and lzop streams, and zlib streams longer than the 4 KiB trial inflate
  (or 256 KiB of its output), have no extent; the trials share the walk budget, charged with what each read and
  wrote. zlib streams are found only by the four common headers (a 32 KiB window, no preset dictionary),
  and not inside SquashFS, UBIFS, JFFS2, CramFS, Android sparse or OTA images, whose blocks they are. A member path
  (`image::member`) on a file that does not start with a filesystem follows `carve`'s validated filesystems only
  (the first 8), and refuses when the member is in more than one; `fs_list` and `fs_extract` without
  `image_offset` follow the one validated top-level filesystem only (with an extent inside the file; not in
  executables), and name the offsets when there are several. Without a cache directory the carve runs on every
  call. A missing
  member's "did you mean" looks at most three levels of nested images deep, breadth first, eight images of at most 256 MiB
  and 128 file heads in all, so a member deeper or behind larger images gets only the refusal. Inside a SquashFS, UBIFS, JFFS2,
  CramFS, Android sparse or OTA payload image it reports only executables, and inside an ext, UBI, tar, cpio or ZIP
  image only candidates whose headers validate; each image's notes count the rest. Past 65,536 candidates left out
  inside images, the rest of the image being scanned is skipped (a limitation says where). `fs_list` does not read
  JFFS2, CramFS or the containers. Its `read` returns at most 16 files of at most 4 MiB each per call; a file is
  judged binary from its first 8 KiB only, so text after a binary header is refused and a mostly-text binary is
  shown as text; text in UTF-16 or another non-UTF-8 encoding is shown lossily.
- `fs_list` reads Inno Setup installers from 6.0 to 6.4 only; older releases, a newer loader table revision,
  encrypted file data and external `setup-N.bin` slices are refused by name. The setup header is matched against a
  few candidate 6.x record layouts (set widths moved between releases); only 6.3 was checked on a real installer.
  `[Dirs]`, registry, icon and run entries, the compiled `[Code]` script, the uninstaller and the embedded wizard
  images are not listed. A tool that reads files of a solid chunk out of order (or only their first bytes)
  restarts the chunk each time, until the per-installer decompression cap refuses. `diff_firmware` compares a
  readable installer as its files plus its setup program (component `stub`).
- `diff_firmware` (experimental) analyses only changed programs: added and removed ones are listed (with the
  endpoints they name), not analysed. It finds headerless code by itself only for Cortex-M (a vector table, or an
  LZSS or LZ4-block payload behind a header that describes it) and ESP images; MIPS, Xtensa without an ESP header
  and other Raw profiles need `as_raw` per side. Payloads in other codecs or encrypted ones compare by digest, and
  secure-boot signatures are not verified. Each run is budgeted (time, 8 code images by default, a fixed 2 GiB
  read, 64 MiB per analysed image); what a budget leaves out is listed. The time budget is soft: one image's analysis
  is not interrupted once started. On Cortex-M a change that only moves code, data or padding is not reported; a
  change in instruction selection for the same source (another register, a narrower encoding the normalisation does
  not cover) is. A function that differs only in which variable or table it uses is not reported either: an
  address in the image reads the same whatever is there. microMIPS programs compare no functions. See
  [firmware version diffing](firmware-diffing.md#limits).
- `check_claim` (experimental) can only be as certain as its method.
  - A `computes` verdict is verified on the generated inputs only (`sampled`).
  - Static kinds see discovered code and recorded references, not run time.
  - `calls … before` does not check whether a path is feasible, so a mixed answer stays unknown.
  - An absent reference or constant is never refuted.
  - `computes` cannot yet state an end-pointer argument, a context structure or a length in words.

  See [checking claims](claim-checking.md#limits).
- `endpoint_inventory` matches endpoints lexically: addresses built at run time, encrypted or compressed data and
  IPv4 addresses stored as integers in code are not found. `privacy_surface` on a directory analyses only programs
  that import a capture API or name a capture device, and matches init files to programs by path; see its
  [limits](privacy-surface.md#limits).
- Android: DEX files are read and Dalvik bytecode is listed (`dex_metadata`, `dex_code`, with a structured
  pseudocode view), but not decompiled to Java, and DEX code is not part of function discovery or xrefs.
  `privacy_surface` on an APK follows a call graph of direct invokes, virtual and interface invokes resolved through
  the app's classes (by name to overrides, marked `by_name`), callbacks and const-class component starts, within 6
  levels and 2000 methods per walk: reflection, method handles, framework code and run-time loaded code are not
  followed, and keep `no_user_trigger` from being stated. Strings hidden behind decoders are recovered only for
  static decoder methods called with constants and running within a small interpreter's model (no I/O, reflection,
  instance fields or app objects) and budgets. JNI methods registered with `RegisterNatives` are only suggested by
  the strings a library holds; the registration table is not decoded. Obfuscated names are shown as stored;
  `resources.arsc` is counted, not resolved, so `@0x7f...` manifest values stay resource ids; an AAB's protobuf
  manifest and APK signature blocks are not read; a DEX 041 container with several DEX files has only its first read
  (and says so). JVM class files are not read.
- `evaluate_function` (experimental) interprets p-code, not the processor: system calls, imports without a
  model, AVX-512, AES/SHA/`pcmpistri`, x87 `fsin`/`fcos` and other transcendental operations, NEON arithmetic and
  half-precision conversions that Sleigh leaves as processor operations stop the run. The library models leave out
  `%f`-style conversions and `%n`, `vsprintf`-style `va_list` functions, and aligned and placement `operator new`.
  Argument buffers read as zero-padded to their page end, so an unterminated buffer looks terminated. Floats round to nearest even (a rounding mode set at
  run time is not modelled), x87 arithmetic is computed in double precision, and a fused multiply-add rounds twice,
  so a float result can differ from hardware in its last bits. MIPS, PowerPC and RISC-V take no float arguments or
  results. A `string_decoding` replay starts at the block holding the call, so arguments the caller set up in
  earlier blocks are not seen.
- Object files: ELF, COFF and 64-bit Mach-O objects and members of `ar`, `.lib` and universal libraries (no
  32-bit Mach-O objects or core dumps); one member per project; ELF TLS, Mach-O TLV and 64-bit MIPS composite
  relocations are left unapplied and reported; library signature patterns miss functions a linker relaxed. See
  [object files](object-files.md#limits).
- MSVC x64 `__CxxFrameHandler4` tables: a statically linked handler has no name and its tables no magic number, so
  it is read only when every table it names decodes; one malformed table leaves all of them in
  `undecoded_handlers` (with a warning when most decode). Code split into chained unwind fragments is not read, so
  a split function's try blocks miss it ([MSVC C++ metadata](file-formats.md#msvc-c-metadata)).
- Swift: names are demangled (the current mangling, Swift 4.0/4.1 `_T0` and 4.2 `$S`; the old Swift 1-3 `_T` names
  stay mangled). Mach-O Swift metadata is read (types, fields, conformances, protocols) and names a stripped
  binary's metadata accessors and protocol witnesses; the rest of its own functions (methods, closures,
  specializations) stay `sub_`. Not read: the ELF and COFF Swift sections, class vtables (method names), and
  associated-type records. A witness of the binary's own protocol is named by position, since the binary does not
  keep its requirements' names. Witnesses are left unnamed for local types, types in constrained extensions
  (reported without their `where` clause), conditional conformances with a same-type (`where T == Int`),
  same-shape or `~Copyable` condition, and conformances of imported types other than standard library types such
  as `Int`, `String`, `Array` and `Optional` (Foundation's `Data` or Objective-C classes stay unnamed). Identical
  functions the linker folds into one get one of their names (a witness and an accessor sharing code are left
  unnamed when the metadata names them differently) ([plan](plans/2026-12-05-swift-metadata.md)).
- ELF import names with a symbol version or `@plt` suffix (`foo@GLIBC_2.2.5`, `foo@plt`) stay mangled, C++ and
  Swift alike.
- Not built yet: C++ scalar field types beyond floats (integers, nested structures), Itanium exception
  tables, and per-function (rather than
  per-binary) invalidation of stored decompilations after edits.

## Library identification

- Bundled signatures recognise the library builds they were made from, not every version of a library.
- MSVC runtime (Visual C++ CRT and UCRT) names come from CRT 14.29 to 14.40 and one UCRT build, that of SDK
  10.0.10240 (the only UCRT `xwin` fetches, whatever SDK is asked for). On clang-cl and lld-link builds against
  later CRTs they named 56% of the runtime functions on the held-out split (50% x86, 63% x64; `/MT` 57%, `/MD`
  35%, since `/MD` builds link only the runtime's static startup code) with no wrong name, counting a name correct
  when it is any public name of the address. Every split of that corpus links the same UCRT build, so its UCRT
  figure is recognition, not transfer.
- On programs built against a newer UCRT (SDK 10.0.22621 or 10.0.26100, the VS 2019 and 2022 defaults of recent
  years) the rows name only about a tenth of the statically linked UCRT: 0.06 on the four such `/MT` programs in
  the Assemblage subset and 0.07 on VS 2022 builds of Lua, SQLite and tinyxml2, against 0.61 on the nine that link
  the 10.0.10240 UCRT. The functions are found but their bodies changed. The Visual C++ CRT part is not affected.
- On 294 binaries built with Microsoft's compiler and linker (a subset of the Assemblage dataset, mostly `/MD` C++
  programs built with VS 2015 to 2022), they named 26% of the runtime functions at precision 0.9945 (43 wrong names
  in 7,807; `/MD` 0.997, `/MT` 0.993). That subset was used to develop the rules that brought it there from 0.93,
  so read it as an optimistic figure. On 24 VS 2022 builds of Lua, SQLite and tinyxml2 that the rules had not seen,
  the earlier rows scored precision 0.9716; their three kinds of wrong name now have rules, so a rerun of those
  programs (0 wrong names in 1,543) is no longer a clean check. On 24 VS 2022 builds of miniz, pugixml and yyjson,
  which nothing had been tuned on, the current rows score precision 0.9986 (2 wrong names in 1,465), naming 15% of
  the runtime functions (most UCRT functions there come from a newer UCRT than the rows'). The wrong names left on the Assemblage subset are mostly runtime
  functions under another CRT version's name (VS 2015's exception-handling helpers, `__scrt_is_managed_app` as
  `is_managed_app`), short program accessors under a C++ library local name, and Concurrency Runtime code. To keep
  program code from taking runtime names, some runtime functions are never named: exception funclets and handler
  stubs, STL template code in `std`, functions whose names hold compiler-made digits (lambdas, anonymous namespaces),
  and bodies under 32 bytes that call another function, or deleting destructors, unless what they call is known
  (so `type_info`'s deleting destructor, which calls only `operator delete`, is not named in `/MD` images).
  The Concurrency Runtime (`libconcrt`) is not covered. x86 functions discovery misses and bodies whose
  image-relative jump tables or extents differ from the archive's stay unnamed. No ARM64, ATL or MFC. See the
  [Windows corpus](flywheel.md#windows-corpus).
- Runtime names that only the static runtime defines are held back in an image that imports the runtime's DLL
  (`ucrtbase` or `api-ms-win-crt-*`, `vcruntime140`, `msvcp140`). A DLL loaded only through delay-load imports is
  not seen, since the import list identification reads holds only the regular import table, so such an image is
  treated as linking the runtime statically.
- rampage's PDB reader refuses some link.exe PDBs whole ("empty or oversized function name"): one of 295 in the
  Assemblage subset. Such a binary gets no PDB names.
- The bundled corpus's recall on matched library versions is below the 80% the project aims for; see the
  [signature corpus](signature-corpus.md).
- On firmware built with a GCC release the embedded set was not trained on, identification names 64% (Cortex-M4F)
  and 46% (Cortex-M0) of library functions on the held-out fixtures, with no wrong name. Library functions only the
  firmware's own code calls (such as `qsort` there) need a signature match, since the call graph names only
  callees of named library functions; see the [embedded firmware set](signature-corpus.md#embedded-firmware-set).
- The embedded call graph leaves out weak functions that are empty in some reference (the HAL's `*Callback` and
  `*_MspInit` defaults, `__aeabi_idiv0`), so they stay unnamed even where the firmware links the library's default.
  Weak library functions with a real body that an application may override (`HAL_InitTick`,
  `vPortSetupTimerInterrupt`) keep their library name as a callee, so an application's own override of one can be
  named after the library's.

## Annotations

- An annotation log holds at most about 7,000 current annotations (fewer where data types, patches or type libraries
  are used), as its readers open at most 8,192 lines. Superseded edits do not count, as a full log is compacted; see
  [persistence](cli-reference.md#persistence-and-shared-edits).

## Debugging

- rampage never launches or attaches to a process: it connects only to a GDB remote stub the operator started.
- Apple `debugserver` and Windows targets through `gdbserver.exe` or `lldb-server` are *experimental*: tested
  against protocol transcripts. `debugserver` also passed a live acceptance run on arm64 macOS (2026-11-11:
  break, step out, watch, interrupt and snapshot); the Windows path has not run against a live target.

## Data disclosure

rampage itself uploads nothing, but an AI client sends tool results (strings, disassembly, decompiled code) to
its model provider. Make sure you may disclose that material; see
[data disclosure](mcp.md#authorization-and-data-disclosure).

## Benchmarks

The [head-to-head benchmarks](benchmarks.md) use one model and one client, on tasks written by the rampage
project. They are not general accuracy guarantees.
