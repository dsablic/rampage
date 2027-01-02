# Changelog

All notable changes to rampage are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org);
see the [stability policy](docs/stability.md) for what the version promises.

## Unreleased

### Changes

- `rampage function decompile --all FILE` writes the C of every function in address order (`--json`: an array), several
  worker processes at a time (`--jobs`), each decompiling many functions. A Mach-O of 8,232 functions takes 43 s on a
  14-core machine.
- `decompile` with a list of addresses is faster: a worker decompiles up to four functions, then the callees whose
  parameters say what a constant structure holds, and the program's language is asked of a worker once. 39 functions
  of the same Mach-O in three calls take 3.4 s in place of 13.4 s.
- Calls in object files and static libraries (`.o`, `.obj`, `.a`) to functions of other files keep their arguments. What
  stands for such a function was read as one without parameters, so nearly all showed as `f()`, and their callers lost
  the parameters they passed on: of 2,855 such calls in Lua, Mbed TLS and zlib built by GCC for ARM64, 2,605 have as
  many arguments as declared, in place of a handful.
- A register that ARM code pushes only to keep the stack aligned (`push {r3, r4, r5, lr}`, all over GCC's Thumb code) is
  no longer taken for a fifth argument, nor for a fourth where it is popped back before a tail call. Ghidra also filled
  in the arguments before it, and gave the caller four parameters. In the same programs as Thumb, 19 of 6,635 calls
  have an argument too many, in place of 143.
- Decompiling a function that steps back from an indexed pointer into a stack buffer (`run[i - 1]` in an insertion
  sort) ends. Ghidra moved the buffer's start lower in each round of its analysis, without end.
- Decompiling a function that ends with a jump to a very large one no longer decompiles that one, of more than 16,384
  p-code operations, to see whether it returns something; a `WARNING` comment says so.
- Functions that only a Cortex-M ELF's data names are found without symbols: the handlers of command tables, arrays of
  function pointers, device records, callbacks in literal pools and the `.init_array` and `.fini_array` entries. Nothing
  calls them directly, and in an image linked at 0 a table's address was not taken for a reference, so a stripped image
  lost them all with everything only they call. A word in data counts when what it points at can begin a function: a
  `push {…, lr}` after the end of other code, or, for a leaf, code that saves what it uses, in a table of such pointers
  or at an address no small constant reaches. Case labels, strings and constants that reach into code do not.
- Functions that only the relocated data of a 32-bit ARM or MIPS shared library names are found without symbols: the
  methods in tables of operations, callbacks in structures, the handlers of `{name, function}` records, and what only
  they call. Such libraries mostly have no unwind tables, so 1,065 of the 1,235 functions of Debian's MIPS `libcurl`
  are found in place of 386, and 9,974 of the 10,540 of its `libcrypto` in place of 6,565. The labels of a computed
  `goto`, which such tables also hold (the interpreters of Lua, Python and Ruby), are not taken for functions.
- The cases of a Thumb `tbb` or `tbh` switch are decoded as Thumb in a stripped ARM library. They were read as A32 where
  no symbol said otherwise, which lost the rest of the function and what it calls, and made up calls to nowhere: 240
  of the 255 functions of Debian's ARM `libpcre2-8` are found in place of 133.
- Large stripped 32-bit ARM libraries are analysed in seconds: Debian's ARM `libgobject` never finished and takes 2 s,
  `libgio` 0.4 s, `libcrypto` 4 s, `libruby` 5 s. Which code is Thumb was worked out again for every level of calls, and
  could change back and forth without end.
- The unnamed code of a stripped ARM library between two Thumb functions it exports is taken for Thumb, and an even
  address in Thumb code for data unless A32 code opens there: a pointer to Thumb code is odd. The tables of such a
  library's switches are no longer functions of a few bytes.
- The cases of more 32-bit ARM switches are followed: GCC's Thumb-2 tables of words (`adr r3, table; ldr.w r2, [r3, r0,
  lsl #2]; add r3, r2; bx r3`, or a load into `pc`), Clang's A32 ones (`ldr r0, [r2, r0, lsl #2]; add pc, r2, r0`), a
  `tbb` or `tbh` whose default only returns (`it hi; bxhi lr`), and one with other instructions between the comparison
  and the jump. The cases were lost with what only they call, and Clang's tables became functions.
- So are those of the switch GCC writes in position-independent A32 code, a jump into a row of branches (`addls pc, pc,
  r3, lsl #2`). In Debian's libraries for older ARM processors (`armel`) 1,099 more functions are found: 254 of the 265
  of `libpcre2-8` in place of 96.
- The joins inside a function that others only jump to are no longer split off as functions of their own.
- So are the cases of a 32-bit ARM switch whose bound is too wide for a comparison's immediate and is in a register
  (`movw r2, #781; cmp r3, r2`), as in the parsers Bison and Lemon write: `ruby_yyparse` of Debian's `armhf` `libruby`
  has 38,588 of its 42,380 bytes in place of 3,072. The bound may come from a literal pool, also one before the code,
  whose words were not read. 120 more functions are found in the `armhf` libraries and 568 in the `armel` ones.
- The cases of many more x86 and x86-64 switches are followed. GCC often compares the index as a byte and then extends
  it (`cmp al, 7; ja; movzx eax, al`), compares memory and reads it again, or repeats the comparison at the end of a
  loop, and none of these was understood. In Debian's `amd64` libraries discovery now covers 95.3% of the functions'
  bytes in place of 90.3%: `match` of `libpcre2` gains 69 KB and `sqlite3VdbeExec` 30 KB. Functions that end in a jump
  to such a function now call it in the C, where they repeated its code.
- So are those of position-independent 32-bit x86 code that keeps the global offset table's address on the stack:
  `inflate` of Debian's `i386` zlib has all of its 10,836 bytes in place of 320.
- Interpreters that jump through a table of label addresses (a computed `goto`) are followed on x86 and x86-64, though
  the loader writes the table and no comparison bounds its index: a table shorter than the index's mask ends at the
  first word that is no code address. Of Debian's `amd64` libraries, `_PyEval_EvalFrameDefault` of `libpython3.11` gains
  56 KB, Ruby's `match_at` 24 KB, and Lua's `luaV_execute` is whole. Tables of functions are not taken for labels.
  `luaV_execute` of the `i386` library decompiles, where Ghidra took a string's address for a case and gave up.
- The decompiled C of stripped position-independent 32-bit x86 code knows what `__x86.get_pc_thunk` returns: it names
  the functions, strings and data reached through it and shows `switch` statements. Lines with `unaff_EBX` and the like
  fall from 924 to 9 in Debian's `liblua5.4`.
- The code a `__builtin_setjmp` resumes at, which only a stored address leads to, belongs to its function on x86, ARM
  and MIPS. It was a function of its own that overlapped the first, or was missed in Thumb code: `rb_vm_exec` of
  Debian's `libruby` was in up to nine pieces. A MIPS `teq $zero, $zero` (`__builtin_trap`) ends its path.
- The decompiled C has the code a `__builtin_setjmp` resumes at, under `if (__builtin_setjmp() != 0)`. It was left out:
  `rb_protect` of `libruby` stored 0 where it stores the state of an exception.
- The import stubs of a large 32-bit ARM library have the right names. With a global offset table of more than 4 KiB
  many took the name of another import: 1,934 of the 3,113 of Debian's `armhf` `libcrypto`. A call of a stub misnamed
  after a function that never returns ended the code there, and `libruby` lost all that its start-up calls: 6,557 of its
  6,908 functions are found in place of 4,614. The stubs no longer refer to addresses halfway to their slot, which made
  5,500 functions that are none in the `armel` libraries, and the first stub starts after the header's last word.
- A shared library's calls of functions it exports itself keep the arguments a caller only passes on, and the result of
  a tail call. They go through a PLT stub or, on MIPS, through the global offset table, and the C showed neither: zlib's
  `adler32` read `void adler32(void)` and called `adler32_z()`. The C now names the function, `sum` in place of
  `sum@plt`, unless you named the stub or gave it a signature. A MIPS jump through `$t9` to a function of the image is
  a call without warnings.
- A function that ends in a jump to an import returns what the import does: zlib's `zcalloc` read `void` and called
  `malloc`. The warnings "Could not recover jumptable" and "Treating indirect jump as call" no longer appear where the
  jump is known to go to a function, as in every import stub of a PE or Mach-O file, and in those of
  position-independent 32-bit x86 and of RISC-V code: `log@plt` jumped through `unaff_EBX + 0x24`.
- A function that ends with a call through a pointer, such as `object->table->destroy(object)`, no longer says "Could
  not recover jumptable" and "Treating indirect jump as call", nor calls the pointer `UNRECOVERED_JUMPTABLE`. Both
  stay where an index chooses the target or the function's stack frame is still there, which may be a switch that was
  lost.
- RISC-V calls through a pointer no longer show the mask `jalr` applies: `(*pcVar1)()` in place of `(*(code
  *)((uint8)pcVar1 & 0xfffffffffffffffe))()`.
- Imports called through a `.plt.got` on x86 have their name. All but the first stub there had it on the padding before
  them, and their callers called a `sub_…`: 316 stubs in Debian's `amd64` libraries, `rb_yield` of `libruby` among
  them.
- A function that ends in a jump to another does not take that one's result where its code speaks against it: on
  AArch64 when it returns a structure through `x8`, elsewhere when another path ends in a library function that returns
  nothing, such as `free`.
- Large Thumb-1 functions (Cortex-M0 and M0+, older ARM cores) stay whole. Their `b` reaches 2 KiB, so compilers jump
  further with `bl`, which discovery and the decompiler took for a call: newlib's printf fell into over a hundred
  invented functions that called one another in the C. A `bl` out of `b`'s reach is now a jump where the code it leads
  to uses registers or stack that only its caller can have saved. Switches that load a word from a table and move it to
  `pc` are followed too, also past a default out of reach (`bls` over a jump) and with the table's address kept on the
  stack, so the functions only their cases call are found.
- The other `switch` forms of Thumb-1 code are followed, in discovery and in the C: GCC's calls to libgcc's
  `__gnu_thumb1_case_*` helpers (built for size or position-independent), recognised by the helpers' code, whose table
  after the call was decoded as instructions, and Clang's, which add a byte or halfword from a table to `pc`, or a word
  to the table's address. A helper's call shows as the `switch`, not as a function that does nothing. Functions that
  only such cases call are found.
- Decompiled C shows a `switch` whose table ends where the image's readable memory does. Ghidra read eight bytes for
  each entry, failed on the last one and left an indirect call with a warning.
- Decompiled Cortex-M exception handlers return nothing and take nothing. A function that the vector table names and no
  code calls has only the processor for a caller, but what it left in `r0` read as its result, and what it found in the
  argument registers could show as an argument of the calls it makes. A signature from a library, debug information or
  the analyst still counts.
- Hard-float ARM ELF: a function that stores its float result and leaves it in `s0` too returns `float4` also where its
  callers only pass the result on, as in `set_pwm(0, pid_step(&pid, error))`; it read as `void`. The function called next,
  by a call or a tail call, has to take a float in `s0`: its own code reads the register first or passes it on to one
  that does, or it is an import whose C library prototype says so.
- Hard-float ARM ELF: a function that returns another call's float result as it is (`return to_radians(x)`) returns
  `float4` instead of `xunknown4`, unless it or a function it calls may leave a double there. One whose last call
  returns a float, stored or not (`s->w = sinf(x);`), returns nothing where every caller is known and none can read
  `s0` after the call; it seemed to return that float. A function that an export or a pointer names keeps the result.
- Hard-float ARM ELF: a function that returns a `double` returns `float8`. It showed the low half only, as `xunknown4`
  (`return SUB84(x * 0.5,0);`, and `return 0;` for `return 1.5;`), or nothing where it also stores the value. Its
  callers show the call's result as one value instead of `CONCAT44(extraout_s1,…)`.
- Hard-float ARM ELF: a function that returns a call's float or double result after other work
  (`x = f(p); p->n = 1; return x;`) returns it where a caller reads it. It read as `void`.
- Hard-float ARM ELF: a `double` parameter is one (`float8 param_1`), and calls pass it. It showed as `in_d0` or as two
  floats, and calls left it out or passed its low half or two halves. A register left empty before it, as `s1` is in
  `f(float, double)`, is no parameter. Also for a Cortex-M4F, whose FPU has no doubles, so that code moves their halves.
- MIPS: calls through the GOT keep their names in decompiled C after another call where the compiler kept `$gp` in a
  register that a call may change, as it does for a callee it knows leaves that one alone. They showed as
  `(**(code **)(v + -0x7f94))(...)`, mostly in MIPS16e programs, whose code cannot use `$gp` directly.
- Calls no longer show the called function's own address, or MIPS's global pointer, as an argument
  (`handle_request(s,0xa91)`), where an argument register that the callee does not read held it only for the call.
- A loop that calls one function through a register names it (`dispatch(c,argc)`) where the compiler loads the address
  once and knows that the function leaves the register alone. It showed as `(*pcVar5)(c,argc)`.
- A state machine that enters its loop in a known state (`state = 3; for (;;) switch (state)`) shows its `switch` with
  every case. On x86, x86-64 and RISC-V it was a call through a table entry, with the rest of the function missing; at
  `-O1` and `-Os`, also on ARM and MIPS, cases could be missing and the others have wrong labels (6 to 10 for 3 to 7);
  and zlib's `inflateBack` for MIPS had one case of six.
- Windows x64: a function that reads both `xmm0` and `rcx`, each the place of a first argument, has the same C every
  time. Which one was `param_1` depended on where the program's memory lay, so now and then a function's parameters
  changed from one run to the next.
- 32-bit ARM: `ldr pc, [sp], #4`, how a lone `push {lr}` is popped, is a return also in a function that makes a call on
  one path only. It showed as a call through `UNRECOVERED_JUMPTABLE`, whose result the function returned.
- Functions with a `switch` on a value looked up in constant data (`switch (*names[i & 7])`) decompile where Ghidra took
  the lookup's index for the switch value and followed table entries that the bounds check excludes: such a function
  was refused with "Unavailable instruction".
- A jump target counts as a function of its own while two functions jump to it. Some were kept with one jumper left, so
  pieces of a function were listed as functions. `ANALYSIS_VERSION` is 26, `DECOMPILE_CACHE_VERSION` 29 and the worker
  protocol 29, so stored results are redone.
- Decompiled C shows a jump to another function at a function's end (a tail call: `pop {r4, lr}; b log`) as a call and
  a return, with its arguments and its result. It showed what the other function does in place of the call, or nothing
  where that is an empty stub, so that a `switch` logging a message per case read `return "message";`. Conditional
  jumps are included. What counts as another function: one that something calls, or that has a name other than a split
  part's (`parse.cold`). A jump made while the caller's frame is still in place stays inside the function. Worker
  protocol 25; `DECOMPILE_CACHE_VERSION` is 18, so stored decompilations are redone.
- Decompiled C ends at a call that does not return where it showed the code behind the call, another function or a
  landing pad, as a loop. `__cxa_end_cleanup`, which ends C++ landing pads on ARM, `__assert_func` (newlib), `__assert2`
  (Bionic), `__clang_call_terminate`, `__cxa_call_terminate`, `__cxa_throw_bad_array_length` and `_Unwind_SjLj_Resume`
  are known not to return, by discovery too, and in decompiled C so is a function that identification matched to one of
  the known names. Of any other callee the call itself tells: a constant the caller loads lies behind it, or, with the
  caller's frame still in place, the start of another function. `ANALYSIS_VERSION` is 23, so stored analyses are
  redone.
- `search` works on object files. In one that uses any external symbol, so nearly every one, each mode failed with
  "search mapping extends beyond retained image bytes"; in the others bytes were matched without their relocations.
  `functions_referencing` finds the users of an extern by its name.
- `evaluate_function` on object files reads their data with the relocations applied, so calls through function pointers,
  the GOT and pointer tables work. A call to an extern stops with `external_call` (it ran to the step limit), and a
  read of an extern variable with `external_read` (it gave 0, and with it a wrong result).
- `read_data` gives no file offset for what stands for an object file's externs and GOT; it gave one past its end.
- Decompiled calls of the C library's math functions (`log10f`, `ceilf`, `powf`, `ldexpf`, `frexpf`, `fmod`, ...) have
  their prototypes, so that float arguments show: `log10f()` is `log10f(param_1)`. The prototypes follow how the file
  says it passes floats: ARM code with floats in core registers is decompiled with that convention. A program's own
  `logf("level %d", n)` is not taken for the library's.
- Decompiled hard-float ARM functions that compute an integer in a float register and move it to `r0` at the end
  (`return (int)floor(x)`) return it; some read as `void`.
- Decompiled calls keep the address of a local the caller has just stored through (`str r3, [r2, #-4]!`, or a word
  stored at `[r2]`), whatever is known of the callee. Without it `v = -1; get(&v)` lost its argument, nothing seemed to
  write `v`, and a loop waiting for it became `while( true )`.
- `decompile` shows what a constant structure holds where its address is passed to a function (a pin or bus descriptor
  in flash): `bus_open(0x80001f8,5); /* sensor_bus: {0x0: 0x40005400, 0x4: 0x61a80, 0x8: scl_pin {...}} */`, split into
  the fields the called function reads, with functions, symbols and strings by name.
- Decompiled ARM (A32) functions that pop one register into `pc` (`pop {pc}`, `popls {pc}`) return there; that was
  shown as `(*UNRECOVERED_JUMPTABLE)()`.
- `xrefs` `to` a function lists the data words holding its address as `data_references`, apart from the code
  references: vtable slots, handler tables, constructor lists, factory pointers, each with its section, what holds it
  and the evidence (a relocation, or an aligned word equal to the entry with the right ISA bit). Such a function had
  only "no direct reference"; that note now says what data was searched. `function_summary` shows the first three, and
  the `import_summary` of `function_graph` counts functions named by data the code refers to as a reason it is not
  complete. An odd (Thumb, MIPS16e) code pointer given as `to` finds its function. An address in code where no function
  was discovered is searched for as well. Counted wherever they lie: words the image's relocations name (chained binds
  to weak functions the image defines among them, marked `bound_by_name`) and entries of a recognised vector table;
  elsewhere in code, words that discovered code reads, that stand beside another function's pointer, or in a record
  code refers to, so tables merged into the code of a stripped image are found. What was not searched, not decoded or
  not counted is named, next to code references too. In firmware linked at address 0, where most functions' addresses
  are plausible numbers, such a value counts only near another function's pointer; where only values speak for a
  pointer the note says so.
- `xrefs`, `search`, claims and the call graphs find references to a Thumb or MIPS16e function made through its odd
  code pointer; they were recorded, but only listed for the odd address.
- A vector table ends with its symbol, or before the next object; a table right behind it was read as interrupts.
- A relocation with a hostile symbol index no longer makes the string table read as imports.
- `xrefs` pages carry `next_offset`, one numbering over code rows and data words, and are cut to whole rows where a
  long page passed the result limit and broke off inside the JSON.
- `search` `functions_referencing` a name the image does not import answers with `import_note`: not imported, an exact
  0, where the import table is complete, with the address when the image defines the name; it said "incomplete
  evidence". Static (static PIE too), packed and Raw images, and any with an empty import table, keep the uncertain
  answer, with the reason. Names as rampage prints them (`operator new(unsigned long)`, `foo@plt`) find the import,
  whatever is left out of return type, template arguments, parameters and qualifiers, and the note names it; special
  symbols (`vtable for ns::Q`) match their own kind, in `c++filt`'s spelling too. An import
  that shares the name but was not matched is named and keeps the total from being exact.
- Imports of a dynamic ELF without section headers that exports nothing (an empty GNU hash table) are listed: the
  length of the symbol table is taken from the relocations, and a warning says that the file does not record it.
- `function_graph` `reach_depth` says when the overrides of several classes were followed together
  (`import_summary.classes_merged`, the classes with implementations of their own, and a note), and names the root's vtables to restrict the walk to. The default is
  unchanged.
- `fs_list` `read` with `contains` and `limit: 0` pages every path of `subdirectories_not_read` and
  `links_not_resolved`, which stopped at 16. Paths in `read` that do not exist keep their error.
- `read_data` words have `points_to`: the function (a Thumb or MIPS16e pointer's ISA bit read), object or register a
  pointer leads to, and the first four words of plain data there (`words_more` counts the rest of a sized object).
  Where relocations list every pointer only the words they name have it, small addresses included, and
  `numbers_equal_to_addresses` counts the others that equal an address. The data references of `function_summary` name
  MIPS16e and microMIPS functions too.
- `search` `functions_referencing` an import is answered from the reference index, as an address or string already
  was: only blocks holding a reference to the import's slot or stub are decoded. On a large image the instruction
  budget had ended the scan with 0 hits. A function referencing the target from several instructions lists them in
  `code.sites` (every `functions_referencing` kind).
- `function_graph` `reach_depth` gives `import_summary` on its first page: each import the subtree calls once, those
  only read apart, and `complete`, with the reasons when the walk may have missed some (depth limit, unresolved
  indirect calls, undecodable code, functions whose address is taken). `limit: 0` returns the summary without the
  rows, and with `offset` pages the names. `depth_limited_functions` now counts functions at the limit that call an
  import not listed, not only those that call further functions.
- `peripheral_map` `from` rows carry `uses_string`, a distinctive string the callee itself references (often its log
  tag); `vectors` lists every slot of `default_handler` and `shared_handlers`, which stopped at 16 unmarked.
- `function_summary` (the brief) pages: `calls_next_offset` and `references_next_offset`, passed as `callee_offset`
  and `reference_offset`, reach the callees, strings, data and constants past the first 32.
- `fs_list` `read` of a directory with `contains` gives `subdirectories_not_read` (how many, the files below them and
  the first paths) and counts binary files, which are not searched, in `files_binary_not_searched`; they were counted
  in `files_without_match`. Links that lead nowhere (`links_not_resolved`) and special entries are counted too, a
  directory without an entry of its own can be read, and a directory of thousands of entries no longer takes time
  quadratic in them.
- Decompiled calls keep register arguments the caller only passes on: its own parameter still in place (`r1` never
  written, `s0` only copied aside), or a value loaded for the call and stored as well. They were left out where the
  callee's prototype is not derived (float parameters, indirect calls). A register is added only when the callee's own
  code reads it as a parameter, on any path. What the caller computed for something else is added only when the callee
  reads the register on every path, and what an earlier call left in one never is, unless it is that call's result. When
  in doubt the argument stays out: registers a callee saves to its frame the way a variadic one does are not added,
  whether or not it reads them back, nor is a register that on some path already holds a value of the callee's own (a
  local variable that is not always set reads the same), and an alignment hole or a parameter the callee does not use
  adds nothing for that call. This holds on every architecture: `exit(main())` shows its argument in a static musl
  program. The function is decompiled again for this, which takes about as long as the first time where an argument is
  missing (two of the largest functions tried went from 2.1 to 3.8 s and from 0.8 to 1.3 s) and little where none is;
  the arguments the first decompilation shows stay as they are, or the call is left alone. If the second one fails or
  runs out of time, or the function is too large (16,384 p-code operations), the first result is returned with a
  `WARNING` comment that says so, and one that failed or ran out of time is not stored. A call that now fills every
  argument register shows one on the stack only if the first decompilation did, or if the callee reads that place on the
  stack as a parameter: what else lies there is the caller's own frame (`push {r3, lr}`, a local). The mark
  `/* inferred */` follows each argument added this way, in a register or on the stack, and a parameter left out before
  a later argument leaves its register in its place (`/* r1 left out */`).
- Decompiled calls of `open`, `openat` and `fcntl` (and their `64` forms) and `ioctl` show at most one argument after
  the fixed ones. `open` and `openat` show none when their flags are a constant without `O_CREAT` or `O_TMPFILE`, in
  Linux images (by their dynamic linker or C library; MIPS has its own values) and Mach-O. A prototype from you or from
  debug info is taken as it is, and a function of the program's own with such a name (one neither imported nor
  identified as the library's) shows all its arguments. `open64`, `openat64` and `fcntl64` now have prototypes.
- A function decompiled a second time in one session no longer prints the address of a global (`&uRam20000000`) as a
  number.
- Hard-float ARM ELF: a function that leaves its result in `s0` and stores it too returns `float4` instead of `void`,
  when the code after a call to it reads `s0`, and no caller reads `s1` as well (two floats came back, which stay
  `void`).
- A constant addressing a table of pointers, to code (a vtable) or to strings, whose first bytes are printable no longer
  prints as a string: it prints as the table's name (a symbol, the name given with `rename`, or `vtable_<class>` from a
  vtable symbol), else as an address. `DECOMPILE_CACHE_VERSION` is 14, so stored decompilations are redone.
- `peripheral_map` `vectors: true` lists a Cortex-M image's vector table (Raw, DfuSe, Intel HEX, S-record and ELF):
  every slot with its exception or IRQ name, the handler with the Thumb bit cleared and its function, paged; the
  shared default handler (a shared handler that branches to itself, else one with 4 or more slots or a quarter of
  them) with its slots marked; other handlers several slots share grouped by target. `binary_info` points there when it cuts the list.
- `peripheral_map` `from` gives boot order: for each call a function makes, in call-site order, the peripheral
  blocks the callee and its calls reach (bounded; shared error and reset paths left out and named), and the
  function's own blocks. From the reset handler it answers which peripherals each init call sets up, `main`
  included, which took a reach per callee joined by hand.
- `read_data` takes `raw` and opens DfuSe, Intel HEX and S-record files by path as the other raw-capable tools do;
  it refused a DfuSe file as an unknown format.
- A call that falls through onto its function's literal pool ends its path, and its callee, when no path through
  it returns, is inferred never to return (the caller only through that callee): a reset handler's decompilation
  ran on past its last call into the pool that followed it. A Thumb-1 `bl` into its own function's code is a far
  branch inside the function, not a call.
- `function_summary` (the brief) counts the calls the analysis resolves through a register (a MIPS `jalr` through
  the GOT, an x86 `call [slot]`) as calls, as `xrefs` and `find_main` do; only unresolved ones stay in
  `indirect_calls` (an Objective-C send's edges to the methods it may reach stay a call of `objc_msgSend`). MIPS
  lazy-binding stubs in an image without section headers are named after their imports
  (`signal@plt`) when the code has a stub's shape, and import stubs are never inferred not to return. A stripped PIC
  MIPS daemon's main went from 2 calls, no imports and 82 indirect calls to 39 calls, 28 imports and 1 indirect
  call.
- Hard-float 32-bit ARM (an ELF whose header declares the hard-float ABI): a parameter or call argument in a VFP
  argument register (s0-s15, d0-d7) that nothing else types is a float (`float4`), so a float only copied and passed
  on (or not read at all) is no longer `xunknown4`, and float constants passed to an untyped callee print as floats
  (`1.0`, `3000.0`) rather than hex words. x86, AArch64, softfp ELF and raw images (Cortex-M firmware included)
  are unchanged. `DECOMPILE_CACHE_VERSION` is 13, so stored decompilations are redone.
- `list_strings` `refs` counts references to the string's first byte; references into its tail (a merged string
  other code uses as a string of its own) are counted apart as `tail_references` and `tail_functions`. A string that
  is the tail of others had reported 120 references from 64 functions; it now reports 1 from 1, plus 119 tail
  references from 63 functions. In a Go image, a run holding one referenced literal counts that literal's
  references as the string's own.
- `fs_list` `read` takes `contains` (one fragment or a list): only matching lines come back, numbered by their line
  in the file, each file with `matched`; a directory in `read` (links followed) then reads the files directly in it,
  listing those with a match (`files_without_match` counts the rest, `files_more` those past 64), each file once.
- `search` field mode takes `class` (a vtable address, or a class name matched exactly, else ignoring case; a
  partial or ambiguous name is refused with candidates): only that class's vtable slots and the functions
  referencing its vtables (constructors, destructors) are visited, and the result's `class_scope` names the class
  and vtables.
- The decompiler worker protocol is version 22: a request names the supervisor's build (the version and a hash of the
  vendored Ghidra sources, the shim, the bundled specifications and the worker's Rust), and a `rampage-worker` built
  from other sources refuses it, reported as unavailable; whole-binary evidence stops at the first refusal rather
  than retrying smaller batches. A stale worker beside a rebuilt `rampage` had kept decompiling hard-float ARM
  prototypes with the floats first after that was fixed.
- `xrefs` call `args` follow an argument register set by a copy (`mov r2, r7`, `vmov.f32 s0, s16`) back through
  register copies, earlier in the block and into dominating blocks that no other path between writes (callee-saved
  registers survive calls; a MIPS delay-slot copy reads the register before its own call; a copy into a register
  holding the traced one, `vmov.f64 d8, d1` for s17, follows the same part, s3), to its `value` (`string`, `float`),
  or to `from`: `r1@<function>` for the function's own parameter, `s0@<call>` for a call's result. On a stripped
  hard-float application a constructor call's `r2`, `s0` and `s1`, all copies of callee-saved registers, went from
  `set_by` only to their origins.
- `decompile` `declarations: false` (one function or a list) drops the local variable declarations at the top of
  the body, counted in `declarations_omitted` (with `view: "full"` their tokens go and later spans move; a
  `code_page` and a list's `next` carry the option). A list decompiles up to four functions at once when each runs
  in its own supervised worker process.
- Decompiled 32-bit ARM prototypes that Ghidra recovers list core-register parameters (r0-r3) before VFP ones
  (s0-s15), and call arguments follow the same order: a hard-float constructor taking `(this, name, block, float,
  float)` decompiled with `this` third and the floats first. Soft-float code passes nothing in VFP registers and is
  unchanged.
- `xrefs` call rows carry `args`: the argument registers the call's block sets before the call (core ones, and on
  hard-float ARM, AArch64 and x86-64 the float ones), each with its `value`, the `string` or `float` it is, and
  `set_by`, the instruction that wrote it (or `result of` the previous call). Floats set by a 32-bit write to a
  vector register's low lane (`movss xmm0`, `fmov s0`) read as that float; MIPS includes the call's delay slot.
- `function_graph` `reach_depth` follows calls through `this`'s vtable in a method of known vtables (RTTI, vtable
  symbols, MSVC vftables) to that slot in every table holding the method, at most 256 a call, marks functions first
  reached that way `virtual` and counts the calls in `virtual_calls`. On a stripped hard-float ARM application a
  base method's reach went from 2 functions to one that includes the override's callees.
- `class_evidence` `slot_roles` adds `getters`, `setters` and `calls_slots` (`"4:33"`: slot 4 calls through slot
  33 of `this`'s vtable), and an Itanium row whose vtable has overriding or added methods gives
  `decompile_overrides`, a ready `decompile` `at` list of them (destructors, thunks, pure, empty, getter and setter
  slots left out), at most 16 with `more` counting the rest; the field is omitted when no method is left.
- Discovery follows switch jump tables on MIPS and MIPS16e (absolute word tables, `.gpword` tables added to `$gp`,
  and MIPS16e inline halfword tables relative to themselves, whose entries carry the ISA bit), bounded by an
  unsigned range check even when it sits in an earlier block, and on 32-bit ARM (GCC's inline `cmp; ldrls pc,
  [pc, Rm, lsl #2]`/`ldrlo` and Thumb `cmp; bhi`/`bhs; tbb`/`tbh`). Case code is explored, the whole table is data
  rather than a function or instructions, and functions reached only from cases get their references. A table is
  validated before any instruction-set mode its entries name is learned, and an entry's mode sets its alignment
  (halfword for MIPS16e and Thumb, word for MIPS32 and A32). An odd literal that names Thumb code halfway into an
  A32 instruction no longer starts a function there unless a `blx` calls it.
- `inspect_jump_table` (CLI `function inspect-table`) takes the dispatch jump of any switch discovery resolved and
  reads the table discovery resolved with no `count` (a count given there is ignored, and the result says so; one
  outside 1–4096 is refused); on 32-bit ARM it also reads `tbb`/`tbh`, `ldr pc, [pc, Rm, lsl #2]` and
  `add pc, pc, Rm, lsl #2` tables with a count. Results name the `dispatch`.
- `find_main` says when the chosen candidate's body runs into bytes that do not decode, so code after them (an
  unrecognised table or instruction) is missing from it, and shows its size (bytes and blocks) in the summary and
  the candidate row.
- `function_graph` reach pages its `functions` (`offset`, `limit`, `functions_next_offset`; imports on the first
  page), orders them by depth with direct calls before virtual ones, and takes `virtual`: `all` (default),
  `own_class` (only the root method's own class, from RTTI bases, with a note naming the other vtables holding it;
  a slot that is pure virtual there follows the overrides instead, with a note), a vtable address (slot 0, as
  `class_evidence` gives it), or `none`; other values are refused. On a stripped hard-float ARM application a
  virtual root reaching 341 functions returned the first 100 with no way on; it now pages, and naming one class's
  vtable reached 6. A page whose imports alone pass the result budget keeps at least one function and always moves
  its next offset on.
- `function_summary`'s brief lists the function's resolved `switches` (`dispatch`, `cases`, `entries`, `table`,
  `encoding`), so `inspect_jump_table` can be called on a dispatch directly.
- `list_strings` `contains` takes a list of fragments (any matches, up to 32), and `refs: true` gives each row its
  referencing functions (the first four, with counts; in a Go run, those of the matched literal). Four path prefixes on a 13 MB application came back with
  their functions in one call instead of one call per prefix and a search per string.
- `search` field mode defaults to (and allows) 8,000,000 instructions instead of 1,000,000: a whole 13 MB ARM
  application (1.66 million instructions) is scanned in one call in about 7 s. Its byte and match-work budgets are
  raised to match on every architecture, a 40 s deadline stops it with `time_budget` and `resume_at`, and a budget
  given explicitly (even 1,000,000) is kept. `unknown_values: true` with `value` lists the stores whose value their
  block does not fix as `value_unknown` candidates (at most 100 and about 14 KB, with a total, on the first page)
  after the matches.
- `find_main` shows startup: a "Static initializers" section lists the functions the loader runs before main
  (ELF `DT_PREINIT_ARRAY`, `DT_INIT`, `.ctors`, `DT_INIT_ARRAY` in run order, relative relocations filling a
  PIE's or shared object's zero slots and the sections read when there is no dynamic section; Mach-O
  `__mod_init_func` through chained rebases, and `__init_offsets`), each with its table and index in it, and the
  strings it and its direct callees reference, device nodes, paths and URLs first; initializers that reference
  none, and those with no discovered function, are counted. `privacy_surface` roots use the same list, so a PIE's
  constructors are roots too. Each of main's calls to a function of the image now lists the strings that callee and its own callees
  reference the same way.
- `list_strings` takes `kind` (CLI `string list --kind`): `path`, `device` (a `/dev/` node, also inside a message
  or command), `url` or `format` (a printf conversion; `strftime` formats, `%2F` and `50%off` are not). Paging already reached every match through `next_offset`; the docs now say a
  page ends at its byte budget, not a row cap.
- `decompile` with no `view` returns the code view (C, diagnostics and warnings, no token array), or its page 0
  when the C is longer than a page; `view: "full"` keeps the tokens.
- `decompile` takes `at` as a list of up to 16 addresses or names: `functions` holds each one's view (code by
  default, variables counted and structure rows left out) with its `at`, or its `error`, in one result; those past
  the result budget or a 60-second time budget are left to `next` (the arguments of the call that continues, view
  kept), and a function whose C needs pages is named in `decompile_alone`. On a 16 MB
  ARM application four related functions took one call instead of four.
- `function_summary` with no `view` returns a brief instead of the block graph: size, blocks, instructions, the
  direct calls with names and counts (imports and their stubs marked), the imports called, indirect call and jump
  counts, the strings and other data referenced, constants (immediates of at least 0x100 that are no image
  address) and notable instructions (indirect transfers, system calls, system registers, barriers). `view: "full"`
  returns the graph as before; `summary` and `code` are unchanged. A page offset without a view is refused.
- `fs_list` takes `read`: 1 to 16 member paths returned as text, numbered lines (or `line_numbers: false`) paged
  with `offset`/`limit` within about 50,000 bytes, symbolic links inside the image followed, NUL bytes shown as
  `␀`, binary files refused with a 64-byte `hex_head`, and per-path errors. With a member path, the paths are
  inside `<image>::<directory>`, or beside `<image>::<file>` (`read: []` reads the file; a `/` path is from the
  image root), read from the filesystem staging picks when carve finds several. The 16 init scripts of
  a router image read in one call (the two cut by the byte budget give `next_offset`), where 16 string-listing calls had split and trimmed their lines.
- `search` `field` mode takes `value`: only stores whose block fixes the stored constant to it (at the store's
  width: `strb` of 1 matches 1 but not 0x101, and of 0xff matches -1; conditional stores and `mvn` constants are
  evaluated, pairs and store-multiples counted as unknown), with the stores whose value is not fixed counted in a
  limitation. On a 16 MB
  ARM application, offset 0 with value 1 lists 37 functions (two resumed calls), a sound routine's flag `strb`
  among them, where about 19,000 stores to `[reg]` with no fixed value are left out.
- A `search` instruction scan that reached every block but lacked some evidence (on 32-bit ARM, most instructions
  have no typed operands) reports `truncated: false` with its `incomplete_evidence` stop reason and a limitation
  saying the scan finished; `truncated` is true only for a scan stopped early (budget, cancellation, hit cap), which
  gives `resume_at`.
- `find_main`'s "Static initializers" section says why it lists nothing when no initializer references a string:
  how many reference none and how many start no discovered function.
- `read_data` on initialised writable data (stored in the file, as `.data` is) adds an `initial_value_note` that the
  values are the file's initial values, with the stores the analysis records into the bytes as `runtime_writers`;
  `inspect_data` adds the note; in a section the loader fills (`.got`, `.data.rel.ro`, `.init_array`) the note says
  the file holds link-time values instead. A float global read through a literal pool had shown its value with no word that
  the program may change it.
- `class_evidence` `contains` lists rows whose own name (the last `::` part, template arguments left out) holds the
  text first, then namespace matches, then rows that only mention it in a template argument or a base.
- An argument alias such as `length` for `size` (which `read_data` took) is now reported in the result's
  `arguments_note`, and the agent and desktop assistant take the same aliases as MCP instead of refusing them,
  with the same note.
- Data reads (`read_data`, `inspect_data`) list only the loader warnings that concern the bytes read: ARM EHABI
  warnings about other code are counted in `loader_diagnostics.elsewhere`, not repeated on every read
  (`binary_info` lists them all).
- `capabilities` reports hardware driven through files: `device-shell-control` (shell command strings naming a
  device node or sysfs device path beside `system`, `popen` or `exec*`) and `device-files` (whole device or sysfs
  device path strings beside `open` or `fopen`), with the strings as evidence. `/dev/log`, `/dev/ptmx`, `/dev/shm`,
  cgroups and CPU or memory-manager sysfs files do not count, nor does a usage message's `<port>` placeholder.
- `search` instruction scans (`immediate`, `instruction`, `field`, and constant or import `functions_referencing`)
  start at once on a large image: they read the analysis' sorted block index for the range rather than collecting
  and ordering every block first, and decoders share one instruction-set mode map per analysis rather than
  copying it per search. On a 16 MB ARM application with 19,759 functions an immediate search had spent 45 M of
  its 64 Mi match-work budget before the first instruction and stopped with nothing scanned and no `resume_at`,
  whole image or 8 MB range alike; it now scans 1,000,000 instructions in the first call (8.1 M work, 7.6 s with
  the analysis load, then about 1 s per call) and finishes in one resume (0.6 s). An instruction whose mode or
  get-PC lookahead is unknown is decoded without it and counted in a limitation instead of ending the scan, and a
  budget too small for the first instruction says so.
- `search` `field` mode: `{"kind": "field", "offset": "0x5c0", "access": "write"}` lists each function that reads,
  writes or forms the address of `[reg, #offset]` (any base register but the stack pointer, PC, AArch64 `x29` and
  MIPS `$gp`), with read, write and address counts and up to four sample sites, so "who sets this flag" is one
  call. x86 and MIPS read typed memory operands; 32-bit ARM, Thumb and AArch64 read the rendering, which covers
  pairs, pre- and post-indexed forms, FP/SIMD, acquire/release, exclusive and atomic accesses. `offset` is a number
  (negative allowed) or a decimal, `0x` or negative string; `access` is `any`, `read`, `write` or `address` (an
  `add r0, r4, #0x24` or `lea` passing a sub-object on; a pointer bump such as `add r4, r4, #8` is not one).
  x86 exchanges (`xchg`, `xadd`, `cmpxchg`) read and write, `div` and one-operand `mul` only read, and `nop` and
  prefetches with a memory operand are no access.
- `search` instruction operand globs match numbers in either radix: an operand rendered `#1472` matches `*#0x5c0*`,
  and `[rax + 0x5c0]` matches `*1472*`; a pattern with a digit is also compared with every number on both sides in
  hex, so mixed patterns match, and x86 scales (`rcx*8`) are left alone.
- 32-bit ARM discovery finds constructors in undiscovered code: a literal-pool word holding the address point of
  a vtable RTTI names (or the vtable's start, which Clang loads and adds 8 to) is evidence of code that stores the
  vptr, and the `push {…, lr}` the loading instruction follows (with up to two literal loads before it) becomes a
  function start when it follows a branch, return, padding, literal pool or discovered code, straight-line code
  (no unconditional branch, return or pool word) runs from it to the load, no branch earlier in the same gap
  targets it, and it is not strictly inside an `.ARM.exidx` range with an `.ARM.extab` entry of its own. On a
  stripped ARM C++ application a class's vtable had xrefs from its two destructors only; its constructor is now
  found. With the own-entry `.ARM.exidx` starts below seeded first, the search offers that image 101 starts (16 at
  `.ARM.exidx` range starts, 85 in ranges that may be merged, none inside a single function's range), and its
  functions went from 14,192 to 19,759 in all. The offered starts are explored on top of the finished discovery,
  with only the functions their code touches explored again (and a full second discovery only where that could
  differ, which it did not on that image and does in about 2% of the fixture extensions tested): the extension
  takes 0.2 s there, and the image's function list takes 6.3 s, not 12.8 s with a second full discovery, at
  0.71 GB peak memory, not 1.2 GB. On a stripped Clang build of six classes whose
  constructors are reached only through a factory table, 0 of 6 constructors were found before and 6 now; every
  start found is a symbol's.
- 32-bit ARM ELF discovery starts a function at every `.ARM.exidx` range with an `.ARM.extab` entry of its own,
  whatever its personality: linkers merge only ranges with equal inline descriptors, so such a range is one
  function, and the loader's candidates admit only the compact personalities, which left C++ functions unwinding
  through `__gxx_personality_v0` unseeded. A constant or formed address pointing strictly inside such a range
  (a number that lands in code, an interior label) no longer seeds a function start. On the stripped ARM C++
  application above, 1,343 more functions are found (instructions decoded 1.48 M to 1.59 M) and 31 such values
  are refused; the 28 false starts they had made (round decimal constants, and the shared tails promoted inside
  the bodies they split) are gone, and a static initializer split at one of them is one function
  again, with its 4-byte `.init_array` thunk now a thunk rather than a copy of its body. On a stripped static
  C++ build with exceptions (zig, ARM musl), recall rose from 0.956 to 0.961 and precision from 0.757 to 0.935;
  two functions called only from exception cleanup code, which constants had happened to seed, are missed.
- Discovery's register-carried field pass shares one code-mode map among its decoders instead of building it per
  job, and the vtable-load search finds literal loads in one pass over the code instead of a window per pool:
  on the image above they took 1.4 s and 0.5 s, now 0.15 s and 0.1 s.
- `class_evidence` names each RTTI class's `constructors` (functions outside every vtable that store its vptr at
  offset 0 of an object) and `destructors`, and tags its slots in `slot_roles`: slot numbers, as ranges, that are
  `inherited` from or `overrides` of the primary base's slot at the same number, `added` past the base's last
  slot, the `complete_destructor`/`deleting_destructor` pair, `this`-adjusting `thunks`, `pure` (a zero word the
  dynamic linker fills, or the runtime's handler by name) and `empty` slots, against the primary base (the single
  base, or the non-virtual base at offset 0) found by typeinfo address, so same-named classes do not mix. A row
  lists 64 slots, not 32, with `slots_cut` saying how many more there are: a 40-slot vtable listed 32 before. The
  owned fixture checks constructors and the inherited/overrides/added/empty roles; the destructor pair, thunks and
  pure slots are checked by unit tests of their instruction patterns only. When the program cannot be analyzed,
  the rows come back without roles and a warning says so.
- `read_data` keeps pointer targets in an image with ARM EHABI loader warnings, unless a warning names an address
  in the range read: an unsupported unwind descriptor says nothing about data words. Before, any loader warning
  suppressed every pointer interpretation.
- Decompiled C shows the text a run of constant stores spells into adjacent stack variables (or adjacent fields of
  one base) as a comment after the run: a `std::string` built inline reads
  `local_10 = 0x7070612f; /* "/var/log/app" */` where it was three unexplained integers. At least two stores and
  five printable characters, ending at a stored zero byte or the run's end, in the image's byte order.
- `search` in instruction modes (immediate, instruction, functions_referencing) stopped at its 1,000,000-instruction
  maximum part way through a large image (about 4 MB of a 16 MB ARM application) with nowhere to go next; it now
  gives `resume_at` after a budget or cancellation stop, and the page's `scan_resume` names the `range` that
  continues the scan in the next call. Each resume gets further (instructions before the range start are not
  charged) and skips no block; sites near `resume_at`, and with `functions_referencing` whole functions, may
  repeat across calls. A budget above a maximum is refused naming every maximum, where it said only
  "exceeds a public maximum".
- `search` `immediate` whose instruction scan finished with no hit now checks the aligned data words of mapped bytes for the value
  and lists them as `data_words`, with the function loading each (`loaded_by`) and the `bytes` pattern that finds
  every copy: a float constant such as `1000.0f` (`0x447a0000`), which Cortex-M code loads from a literal pool
  with `vldr` rather than encoding, came back as no hits at all. Values below 0x100 and all-ones words (erased
  flash) are not checked.
- `function_graph` takes `reach_depth` (1 to 64) for what a function reaches through calls, transitively: the
  imports with the depth of the shortest call path and the function calling each, the count and nearest 100 of
  the internal functions, call targets that start no function, and whether the depth limit cut the walk. Cycles
  end (each function is visited once). An import only read through its slot (`stdout`, `environ`, or a
  function loaded into a register) is marked `read_only`, and long lists and names are cut to fit the result. It names what a harness running the function has to
  stub.
- `read_data` over zero-fill bytes (`.bss`, an unbacked RAM region) now lists `runtime_writers`, the recorded
  stores into the window (direct, or through a base register plus an offset) with each store's function, width
  and the constant stored when its block fixes it; it showed only zeros. `inspect_data` over zero-fill bytes
  points at `read_data`.
- `binary_info` on a load-record stream gives `raw.records.next_stream_offset`, the file offset of the next stream
  when a valid one starts right after this one, and a `trailing_note` naming the `raw.offset` that opens it (with
  `raw.length` dropped or adjusted) and `file_layout`'s stream list, where only `trailing_bytes` was given.
- `search` argument errors carry examples: a misshaped `mode` gets a minimal example of its kind (or the list of
  kinds), and `kind`, `pattern` or `reference` outside `mode` the `mode` envelope; a string reference's `encoding`
  may be omitted (UTF-8). `list_functions` called with `start`/`end` names `from`/`to` with an example.
- Decompiled C shows a string the code points at as its literal on ELF, PE and Mach-O images too, and whatever the
  callee's prototype says: a variadic argument reads `printf("build %s\n", "1.2.3")`, a call through a vtable
  `(*...)(this, "icon.svg", "px")`, and a parameter callee inference typed as an integer (from the callee's own
  arithmetic on it) `report(0x101, (uint4)"Starting...")`, where they read as bare addresses before. The strings are
  the NUL-terminated ones (line breaks included) some instruction references at their first byte, read from each
  reference rather than rescanned; a headered image's in read-only memory only (`.rodata`, `.rdata`, an executable
  segment), none in a Go image; a Raw image's in a copied RAM region too, where they read by name
  (`s_ready_20000100`) as their bytes may change. An integer parameter takes only a string's exact start, only from
  a derived prototype (one you or a library gave keeps the integer), and only where the image's constants may be
  addresses (not in an image based at zero, where `usleep(5000)` could equal a string's address). On a stripped
  ARM application a 983-line startup function went from no literals in its 11 progress messages to all 11; on a
  64-bit plugin DLL a 723-line function from none to 26.
- A Raw image based at 64 KiB or above whose copy table puts code low (ITCM at 0x400) keeps the literal-pool words
  that hold addresses: a constant above the low copies (at least 64 KiB) is an address again, so a string in a
  copied RAM region has its xref, `functions_referencing` finds the function, and decompiled code names it. Before,
  low code read as an image based at zero and no constant was trusted. An unconditional jump into another,
  non-adjacent Raw region (a veneer into the ITCM copy) is a tail call to a function there, so the veneer no
  longer absorbs its target. The automatic pointer-table reopen judges the record starts it carries by the
  record round's own test, so it keeps leaves that follow a function's end. On a Cortex-M7 HEX image with an
  ITCM copy, 866 functions became 1,566.
- `fs_list` and `fs_extract` read a firmware file that does not start with a filesystem (a router factory image: a
  vendor header, a kernel, then the SquashFS) at the one top-level filesystem `carve` validates in it (archives
  inside that filesystem do not count), as a member path did, with no `image_offset`; the result gives the offset
  and `image_offset_from` says where it came from. When carve finds several, the refusal names each offset and its
  format. An executable (an installer, a binary with an archive appended) is still refused, the refusal naming the
  filesystems carve finds in it. `fs_list` on `<image>::<directory>` lists that
  directory (it was refused as "a directory"), and `fs_extract` writes it; a `prefix` or `paths` given is taken
  inside that directory.
- A member path missing from its image looks for the member up to three levels of nested images deep, breadth
  first (eight images of at most 256 MiB in all): `update.img::home/root/app` now answers "did you mean
  `update.img::rootfs.ext4.zip::deploy/rootfs.ext4::home/root/app`", where it looked one level down only.
- A Raw record file whose start address lies in none of its runs warns that the address was not used and lists
  the runs; for a load-record stream it says the stream may be for another processor (for HEX and S-records, that
  the address may name boot ROM); a load-record stream for an update's DSP core
  opened with an ARM profile had come up with no entry, no functions and no warning. `file_layout`'s
  `load_record_stream` hint marks such a stream and asks for the profile of the processor the stream is for.
- `class_evidence` counts the vtables its RTTI rows carry as `rtti_vtables_total`: on a stripped ELF the summary
  showed `vftables_total` 0 and no `classes` (both need symbols or MSVC tables) while the rows held the vtables.
  `compact: true` pages RTTI classes as `rtti_classes_compact` rows of name, `vtable` and `slot_count` only, 200 a
  page by default, so a thousand classes read in a few calls, and drops every slot list (vftables then page 100 at
  a time). `rtti_class_limit` above 200 or `vftable_limit` above 100 is refused instead of clamped silently, as are
  `exception_handlers` `limit` above 100 and the workflows' `max_per_section` above 200.
- `find_main` on Raw A/R-profile ARM (`cortex-a-thumb`, `arm`): the entry's last unconditional call before the
  endless loop it parks in, or that never returns, is the candidate at medium confidence (the call before it when
  that one is an exit routine taking its result: `exit(main(...))`), with the system setup, the argument registers
  written before the call and the loop as evidence; with neither, the largest function the entry calls once, at low
  confidence. Cortex-M, MIPS and ESP-IDF startup are read as before.
- `binary_info` on an A/R profile opened without `vector_table` says in `raw.exception_vectors_note` that no
  vectors were read and how to read them.
- `search` takes an `immediate` given bare (`"immediate": "0x3f800000"`, `1000` or `-1`) as its value, as well as
  its `value` object or a bare `value` inside the object; a number past 64 bits is refused as out of range, and a
  wrong shape names the object's fields with an example instead of serde's "expected struct SearchImmediate".
- `decompile` collapses a run of four or more `/* WARNING: Removing unreachable block (ram,0x...) */` comments in
  one address space into one line that counts them and lists the first three addresses, so a function with dead
  branches no longer opens with dozens of them; token spans follow the text, and `find_main`'s preview is collapsed
  the same way. The cached decompilation is unchanged.
- Decompiled Raw code shows a string the code points at as its literal: `sub_8001234("LED")` instead of
  `sub_8001234(0x8004560)`, for a callee without a prototype as well as a stored value. The strings are the
  NUL-terminated ones with a data reference to their first byte, in read-only memory.
  Where the use is a byte pointer (`uint1 *`), the string reads as the analyst's name for it, else as a symbol
  named for its text, `(uint1 *)s_hard_fault_800028e`. Worker protocol 21.
- Socket and name-resolution calls have prototypes (`bind`, `listen`, `accept`, `setsockopt`, `sendto`,
  `recvfrom`, `inet_ntop`, `gai_strerror`, `poll`, `select` and more), so a router's MIPS16e
  `listen(fd, 0x40, 0x281b0)` reads `listen(fd, 0x40)`: the third argument was a register left over from an
  earlier call, not a missing prototype on calls through the GOT. Windows keeps none of them: Winsock's are
  `__stdcall` with a pointer-sized `SOCKET`.
- C++ virtual methods: a vtable slot with the Thumb bit is Thumb code, and discovery decodes it so, also where the
  loader knows no Thumb code (a stripped ARM shared library's methods were not found at all), though not inside a
  function symbol outside the Thumb ranges (ARM code). A table's slots past one or two zero words (pure virtual or
  imported methods, not yet relocated) are read up to the next vtable header, for seeding. A stripped Thumb
  library fixture goes from 5 functions to 17; on a stripped ARM C++ application 32 more classes get a vtable in
  `class_evidence` (1,254 to 1,286) and discovery finds 14,192 functions (14,155 before).
- `recover_classes` types a field as `float` or `double` where a member's decompilation reads or writes it as one
  (and none as a pointer), so a constructor's `field_0x8 = 0x2e158899;` can read as the float it stores.
- `search` byte hits name the function loading the second word of a doubleword or quadword literal load
  (`vldr d16` of two equal floats) as `loaded_by`, as they did the first.
- Triage reads a big-endian image's data words big-endian before calling a high-entropy section compressed, so
  big-endian float tables count as tables.
- `fs_list`, `fs_extract` and member paths read Inno Setup 6.0–6.4 installers (layer format `inno_setup`): the
  loader's offset table locates the CRC-checked LZMA setup header, files list at their install destination
  (`{app}/...`, conditions in the note), and reading one decompresses its LZMA2, LZMA, zlib, bzip2 or stored chunk,
  undoes the call-instruction filter on executables and checks the file's SHA-1 (SHA-256 from 6.4). An installer
  inside a ZIP opens as `<zip>::setup.exe::{app}/x.dll`. Reads go chunk by chunk so each solid chunk is
  decompressed once, under a per-installer decompression cap. Older releases, encrypted data and external slices
  are refused by name and stay ordinary programs elsewhere; `file_layout` and `detect_tools` point at `fs_list`,
  and `diff_firmware` compares an installer's files and its setup program. On an installer-wrapped plugin the
  extracted x64 DLL now matches its SHA-1, and its import thunks read as valid.
- Raw Cortex-M scatter-load reads the startup copy table: when a copy the reset-code follow saw complete is listed
  exactly in a table of `(load, start, end)`, `(load, start, size)` or `(load, start, words)` words, the table's
  other entries are mapped too (code where a reset-table handler or the jump lands, writable RAM otherwise), each
  with its `table_entry`, and
  `raw.scatter_load.copy_table` reports the table. On a Cortex-M7 Intel HEX image with a boot header whose
  handlers run from ITCM and external RAM, the follow had stopped after the first ITCM copy (the loop calls copied
  code before it copies the rest); the table gave the vector table's copy at VTOR, the rest of the ITCM code and the
  external-RAM images, and discovery went from 29 functions to 866.
- Raw `"format": "load_records"` maps a binary load-record stream at `offset`: 16-byte block headers whose bytes
  XOR to zero, a first block with the entry and the stream's length, data blocks at their addresses, fill blocks
  repeating a word, ignored blocks skipped. `file_layout` lists each such stream (one per core, one after another)
  as a `load_record_stream` hint with the selector; a stream is accepted only when every header checks and the
  blocks end exactly at the stated length. On an effects unit's decoded update (three streams, one per core), `cortex-a-thumb` over the main stream found 745 functions with nothing else given, against 722
  from the same code flattened by hand (whose fill blocks were zero-filled, though some repeat a pointer).
- Intel HEX, S-record and load-record files with more runs than the 16-region cap open with their closest runs
  merged, gaps of at most 256 KiB zero-filled (never over a stated region, within the profile's byte cap), reported
  as `raw.records.gaps_filled` and `gap_bytes`; before, they were refused. Files within the cap open as before.
  `export_image` in the original format refuses a patch inside a filled gap. With record input a `regions` entry may take `from` to map a slice of a record run at another
  address (`region` n is the run listed as `raw.<kind>.n`).
- Raw coverage for ARM profiles (the automatic pointer-table trigger, the partial-coverage `next`) leaves out 4 KiB chunks of code
  regions at least half 0x00/0xff bytes that no discovered block starts in, so record runs of tables and assets no
  longer dilute it; the vector-table handlers the note calls outside every mapped region leave out those a startup
  copy mapped since.
- `file_layout`'s compressed-component candidates offer `decoded_size_sums`: two adjacent header words (an offset
  and a length) whose first also stands earlier in the header as an earlier part's size, so the parts end at
  their sum, ranked after the single words. On a chunked update whose zlib payload decodes to an Intel HEX body
  plus a trailing blob, the sum is the decoded size where the single words gave only the body's.
- A new Raw profile, `ARM:LE:32:v8T` (aliases `cortex-a-thumb`, `cortex-r-thumb`, `armv7a-thumb`), opens
  Cortex-A/R Thumb-2 firmware: code is read as Thumb except where discovery follows a switch to A32 (`blx`, a
  `ldr pc` literal, an even code pointer to unconditional A32 code), an odd entry or seed names Thumb code, and the
  pointer-table scan reads Thumb pointers with the A-profile instruction set. On a Cortex-A firmware image whose
  Thumb-2 startup runs `mrc p15`, discovery from the entry went from 392 functions (the Cortex-M profile, which
  stopped at the first `blx` to A32; `arm` refused the odd entry) to 722, three quarters of them opening with
  `push`, with the A32 exception handlers and cache routines decoded as A32 and both states decompiling.
  Cortex-R names (`cortex-r5`, `armv7r`) now select `ARM:LE:32:v7`.
- Raw `vector_table` on the A/R profiles (`ARM:LE:32:v7`, `ARM:LE:32:v8T`) reads the eight A32 exception vectors at
  the base (0xFFFF0000 for high vectors) or a given address: `b` and `ldr pc, [pc, #n]` slots seed their handlers
  in their own state (a literal's bit 0 selects Thumb) and Reset becomes the entry; `binary_info` reports each slot
  in `raw.exception_vectors`, and a refused table warns. Before, `vector_table` was Cortex-M only.
- A Thumb `blx` to A32 at a halfword (not word) address branched 2 bytes past its target: it counts from the
  word-aligned PC now, as the architecture defines. No ARM fixture had one; Cortex-A Thumb-2 code has many.
- The Cortex-M profile's warning about A/R-profile instructions on the reset path names `cortex-a-thumb`
  (`ARM:LE:32:v8T`) to reopen with, instead of `inspect_raw_code`. `ARM:LE:32:v7` refuses an odd entry naming it.
- Raw `vector_table` reads every code region of an Intel HEX or S-record image, not only its first record run: an
  i.MX RT image whose first run is only its 512-byte flash configuration block is searched across the runs (the
  IVT and the table in later runs are found), an explicit address in a later run is read there, and handlers in any
  code region are accepted. Before, both were refused as outside the first run.
- Raw Cortex-M discovery counts as sparse, and runs the automatic pointer-table scan, when function bodies cover
  under a quarter of the code-like bytes (was an eighth). On a Cortex-M RTOS image dispatching through handler
  tables, discovery went from 1,760 to 6,810 functions with nothing given. Between a quarter and a half,
  `list_functions` and `binary_info` `next` suggest `pointer_tables: true` with the coverage; a scan that accepted no
  table on an image whose vector table names handlers outside every mapped region says the code may run from where
  it is copied or linked.
- `endpoint_inventory` scans UCI-style configuration (files under `etc/config/`, or whose first line opens a
  `config <type> '<name>'` section) and shell fragments whose first line sources a library (`. /lib/...`, as board
  setup scripts do without a `#!` line) as configuration-like text; before, a router image's `etc/config/*` and
  `etc/board.d/*` were ignored (its endpoints went from 84 to 96, the web server's listen addresses among them).
  Files are classified by their first 512 bytes (was 64), so a comment header does not hide the first statement.
- A member path missing from the layer it names gets "did you mean" the path through the nested images there that
  hold it (`image::inner.zip::rootfs.ext4::member` for `image::inner.zip::member`): partitions and files that start
  an image (only disk images inside a filesystem), at most four of at most 256 MiB each.
- The "is a ZIP archive" and "is a filesystem image" guidance (`detect_tools`, `binary_info` and other opens of such
  a file) names the `<image>::<member path>` form that reads a member in place.
- `file_layout`'s decoded-size candidate says that a declared size can leave out data the stream also holds (bytes
  after an Intel HEX end record), and that a refused decode names the real size.

- An ELF without section headers (`sstrip`ped router programs) has strings again: its R-X segment, which holds
  `.rodata` too, is scanned as a Raw image's code is (NUL-terminated runs that overlap no decoded instruction).
  `list_strings` on a section-less MIPS program went from 0 to 399 strings, so `triage_report`, `network_surface`
  and `find_main` see them as well.
- MIPS16e functions keep the global pointer they copied into `$s0` in blocks discovery decodes after an epilogue
  (`restore`) or after the path's last GOT load through it (`lw $s0, %call16(f)($s0)` followed by the call through
  `$s0`), so their GOT calls are
  references to the imports: `network_surface` on a section-less MIPS16e program found the callers of `listen`,
  `bind`, `setsockopt` and `socket` it had reported with 0 references. Analysis version 21.
- Reports name an ELF import's library as one of the libraries it needs (`DT_NEEDED`), or the only one, instead of
  "an unrecorded library", with high rather than observed confidence: ELF does not record which library defines
  each symbol.
- A page of results over the 60,000-byte result budget (`list_strings` of long or escape-heavy strings) keeps the
  items that fit, with `byte_capped` and `next_offset`, instead of being cut mid-JSON, which clients rejected; the
  file-bytes `list_strings` fallback is fitted the same way. A `list_strings` row holds at most 16,384 characters
  of its string, with `text_chars` giving the whole length, so a long embedded document no longer stops paging.
- `class_evidence` counts named vtables skipped for one reason in one warning with the first three addresses
  (a stripped ARM C++ application listed one per table), lists limitations only for the format and architecture at
  hand, and on PE says that MSVC tables are `vftables` instead of warning that named vtables need ELF or Mach-O.
- A PE whose import thunks point outside the image under a parsing import directory gets a warning that the file
  was likely transformed after linking (an installer's call/jump filter, or a packer), not only "Invalid PE import
  thunk address".
- `network_surface` accepts Raw projects (`raw`): network-like strings and capability tags apply to headerless
  firmware, and networking functions are found by the names `rename` or `identify_functions` (apply=true) gave
  them, on every image (before, only symbols counted); a limitation says imports do not apply.
- `decode_file_range`, `write_decoded_range`, `binary decode` and `raw.decode` decode `zlib` (header check, Adler-32
  verified), `lzma` (the `.lzma` "alone" format, a stated size or an end marker), `lzma2` (raw chunks) and `xz`
  (one stream, its block checks, index and footer verified). Like `gzip` they stop at the stream's own end and
  refuse a mismatched `expected_output_size` naming the decoded size. A chunked update container's zlib payload
  was refused as gzip before, and a router factory image's LZMA kernel needed a script.
- `carve` reports zlib streams (`zlib`), checked by a trial inflate of their first 4 KiB (at most 256 KiB of output,
  charged to a shared budget) so that chance header bytes are not reported; one that ends within the trial has an
  extent and decoded size. A uImage's notes now give its payload's decoded size and ready `decode_file_range`
  arguments when its header names gzip or LZMA (and the payload starts with that stream's header), as the ARM
  `zImage` path does; `fs_extract` points at them. A `zImage` with an xz kernel, or an LZMA kernel whose header
  leaves the size unknown as kernel builds write it, is decoded too.
- `probe_compression` decodes a gzip, xz, zlib or LZMA stream that starts the range as `framed_stream`, with
  `decode_arguments`, and skips the LZSS/LZ4 sweep when it verifies (`verified`; an LZMA stream, which has no
  checksum, only when it ends on its end marker or at the supplied `expected_output_size`).
- `file_layout`'s compressed-component candidates name the payload's codec (`payload_codec`) when it starts with a
  gzip, xz, zlib (after a 4 KiB trial inflate) or LZMA header, and list decoded-size words whose low 16 bits are zero (a version word as often as
  a size) last.
- A member path (`image::member`) on a file that does not start with a filesystem, such as a router factory image
  (vendor header, uImage, then SquashFS), reads the filesystem `carve` finds in it: the only one, or the one of
  several that holds the member; the offsets found are cached per image. `member_of` gives its `image_offset`. `endpoint_inventory` takes `image_offset`
  and `image_length`, as `fs_list` does.
- `decode_file_range`, `write_decoded_range`, `binary decode` and `raw.decode` decode three more codecs: `lzo1x`
  (raw LZO1X), `lzop` (header and block checksums verified) and `lz4-frame` (LZ4 frames, linked or independent
  blocks, and the legacy format Linux kernels and initramfs images use). These stop at the stream's own end; an
  `expected_output_size` that does not match is refused with the size the stream decoded to. `gzip` decodes one gzip
  member, its CRC-32 and size checked.
- ARM Linux `zImage` kernels are recognised. `carve` tags them (`arm_zimage`). `file_layout` adds an `arm_zimage` hint
  naming the compression, the payload's range and decoded size, the `Linux version` banner, and `decode_file_range`
  arguments. Opening one with `binary_info` says the same instead of "unknown file magic". Payloads are decoded
  within one 5-second budget per call; a payload that is not decoded is still located.
- A new Raw profile, `ARM:LE:32:v7` (alias `arm`), opens A-profile ARM code in A32 state, such as U-Boot. It is
  decoded natively, up to 4 MiB, and decompiles. Before, A-profile names were sent to `inspect_raw_code`. An alias
  such as `arm` refuses bytes that start with a Cortex-M vector table and points at `cortex-m`.
- NXP i.MX boot images are recognised by their Image Vector Table. `carve` tags them (`imx_boot_image`) and no
  longer reports magic-only matches inside them, such as the uImage hits in U-Boot. `file_layout` hints the entry,
  load address, DCD, HAB signature state and a ready `raw` selector. `binary_info` on such a file gives the same;
  a whole SD or eMMC dump with the boot image at 0x400 keeps its container triage.
- `endpoint_inventory` reads a filesystem image (ext4, SquashFS, UBIFS, cpio, tar, ZIP, ...) member by member,
  without extracting it, paging like a directory; `image` names the format. Before, a rootfs image was scanned as
  one blob and gave nothing. On one large binary, analysis for `xrefs` now waits only until `timeout_ms`: past it the
  strings come back untraced with a limitation, instead of a call that ran for minutes.
- The CLI runs `fs_list`, `fs_extract`, `endpoint_inventory`, `lock_mechanisms` and `integrity_checks`: `binary
  fs-list`, `binary fs-extract`, `binary endpoints`, `binary lock-mechanisms` and `binary integrity-checks` (the last
  two take `--raw-json`). Their output is the tools' JSON.
- `fs_list` (and `binary fs-list --summary`) takes `summary: true`: files and bytes per directory, the largest
  files, extensions and setuid/setgid files, in place of a page of entries.
- Raw `pointer_tables` also reads A32 code: word-aligned pointer tables seed functions in `ARM:LE:32:v7` projects,
  automatically when discovery is sparse. On an i.MX6 U-Boot, functions went from 102 to 1,676, so
  `lock_mechanisms` and `integrity_checks` now see its code.
- `integrity_checks` omits 8- and 16-bit matches that the search would find by chance at its size, unless code
  references them, emulation computes them, or there are well over chance's share of them, and says how many it
  omitted; omitted values still warn a fix whose range covers them. A container record's zero byte sum no
  longer counts as a verified checksum.
- `function xrefs` takes `--at` for `--to`, and `annotation record-finding` and `list-findings` take `--at` for
  `--address`, so `--at` names the target address in every command.
- `--help` for `--raw-json` lists every Raw profile with some of its aliases.
- A first `decompile` of a large binary is much faster. The request to the decompiler worker carries the image,
  and its pipe was refilled at most every 5 ms; the pipes now wait until they are ready. On a 17 MB ARM program, a
  CLI `function decompile` with the analysis stored went from 8.5 s to 1.6 s.
- Raw Cortex-M projects map the SRAM below an accepted vector table's initial SP as unbacked RAM (`source.type:
  "initial_sp"`), around the other regions, so `.bss`, the heap and the stack are mapped; before, only the RAM the
  reset code copied to was. A `ram` region holding the stack top keeps the request's mapping. `ANALYSIS_VERSION` is 17,
  and such projects have a new interpretation identity: a patch receipt from before names the old one, so preview it again.
- `file_layout` on files over 64 MiB: a whole-file walk continues with the next 64 MiB even when a list was cut
  earlier (on a 153 MB ext4 image the region list's cut moved it on by 64 KiB per call), and the cut list keeps its
  own `bounds` offset. A selection starting with a filesystem image or archive gets a first `filesystem_image`
  hint pointing at `fs_list`. The compressed-component search samples each payload's entropy once, within a
  256 MiB per-call budget (`container_search.entropy_budget_exhausted`): that image's layout took 28 s, now 2.5 s.
- `privacy_surface` names native audio capture `audio input`, not `microphone`: a capture stream may be a line or
  instrument input. `network_surface` and `triage_report` rate a URL quoted in a message medium, and a
  documentation link there (a protobuf runtime's style-guide link, the Go runtime's godebug page) low; the functions
  quoting a documentation link are no longer ranked as networking code. The protobuf `Any` type-URL prefixes
  (`type.googleapis.com`, `type.googleprod.com`) are not hosts in either report; `endpoint_inventory` files them
  as `namespace` noise. `triage_report` sorts such strings after the others and no longer suggests
  `network_surface` for them alone.
- Function discovery seeds the slot targets of every vtable RTTI names (Itanium): virtual methods, reached only
  through their vtable, were missing. On one stripped C++ ARM binary the function count went from 8,340 to 14,144,
  and `recover_classes` linked 1,254 vtables instead of 152. Analysis version 20.
- `class_evidence`: each Itanium RTTI class lists its primary `vtable` and slots; `contains` filters by class or
  base name, `method` to the classes whose vtable holds a function. Named vtables in `.data.rel.ro` (RELRO) are
  read instead of skipped. The debug-layout review's virtual evidence still names only tables the file maps
  read-only: a RELRO table sits in a writable segment until the loader protects it, so it stays a "not mapped
  read-only data" warning there.
- `decompile` on 32-bit ARM ELF folds literal-pool loads, so float and address constants read as values
  (`* 0.97 + 1.25`) rather than `fRam002437f8`. With no `view` given, a function too large for the full view
  returns the code view (paged if need be) with a `view_note` instead of an error. Decompile cache version 9.
- `inspect_data` words carry `as_float` when they read as a float or double in a constant's range; it also opens
  a bare i.MX boot image as Raw unasked, as binary_info does.
- `search` byte and text hits outside every function name the function that loads them (`loaded_by`): a
  literal-pool constant's user. `rampage mcp tools <name>` prints the shapes of object arguments (`search`'s
  `mode` kinds and their fields).
- `list_functions` takes an address range, `from`..`to`.
- `triage` no longer calls a data section of float tables, names and addresses "compressed or encrypted": it says
  what share of its words read as each. `triage_report` shows at most 3 file paths under one leading directory and
  counts the rest; a lone `\\name` is no UNC path.
- `list_strings` reads a file too short for any magic (a 7-byte version file); archive tools refuse a symbolic link
  naming the file to pass, as byte-range tools do.
- On 32-bit ARM ELF the first PLT stub was named 4 bytes early, on the PLT header's trailing literal word, so
  `xrefs` to that import (and to its `stub` from `list_imports`) found no call. Analysis version 19.
- `find_main` on a Raw Cortex-M project opened without `vector_table` (so with no entry) names the vector table at
  the image's start and its Reset handler, and says to reopen with `"vector_table": true`.
- `file_layout` reports a U-Boot environment (`uboot_environment`): its boot variables, the boot commands it calls
  and whether it calls `hab_auth_img` (whether `bootm`/`bootz`/`booti` authenticate depends on the build).
- `list_strings` on a Raw image (and Xtensa firmware) keeps runs of 16 or more characters that discovery decoded as instructions (text
  decodes as conditional A32): a U-Boot image listed 318 strings, without `bootcmd=`, and now lists 1295.
- MCP tools read a file inside a filesystem image in place: `path` as `image::inner...::member` stages the member
  once under the cache directory (links inside the image followed; at most 4 GiB kept, least recently used
  removed first) and the result says so in `member_of`; an
  `inner` argument on an analysis tool is refused with that spelling.
- Byte-range tools (`file_layout`, `decode_file_range`, ...) given a symbolic link say so, with its target and the
  resolved file to pass, instead of `Too many levels of symbolic links (os error 62)`.
- The analysis store evicts from an index on `(last_used, key)`: on a full store every eviction step had scanned and
  sorted the table, so the first analysis of a 17 MB binary took 20 s instead of 4 s.
- `triage_report`'s notable strings leave out the domain-like names `endpoint_inventory` files as noise (dotted
  identifiers such as `d.Br`, protobuf member names, Go import paths, including a descriptor's `Z%`-tagged one).
- `fs_extract` lists extracted boot images (i.MX, ARM zImage, device tree, uImage) under `boot_images`, each with
  the tool that reads it, where `executables` left them out.
- A raw-capable MCP tool given a bare i.MX boot image (an A32 IVT whose length fills the file) and no `raw` opens it
  with the selector its refusal used to name, and says so in `opened_with`, with the image's `facts` (IVT, DCD
  and HAB state) the refusal carried.
- `rampage mcp tools [NAME] [--group G]` (also `server serve tools`) lists the MCP tools with their groups and
  first sentences, or prints one tool's description and arguments; `--json` gives the rows and input schema.
- `list_imports` rows carry the import's PLT `stub` beside its GOT `slot`, `xrefs` `to` an import's slot lists its
  stub's callers too, and an unknown `to_import` (or `import`, `name`) argument to `xrefs` says that `to` takes an
  import's name.
- `integrity_checks` no longer takes a literal-pool word a CRC routine loads for code evidence on a check stored
  there: a PC-relative load references the constant it loads, not its slot. On a bootloader image, a CRC-8 chance
  match that "code referenced" this way (a CRC-32 routine's table pointer) now goes with the other chance matches.
  Its callers' pool slots still count, where a post-build tool may have written the expected value.
- `endpoint_inventory` drops protobuf and Go noise: a protobuf field's full name (`google.protobuf.Api.name`;
  `.name` is a TLD) is an identifier, a Go import path or a descriptor's `go_package` (`github.com/org/repo`,
  `Z9google.golang.org/...`) counts under the new `import_path` noise, two-group IPv6-looking text in binary data
  (`7C::7`) is not an address, and a descriptor's `java_package` loses the tag byte glued to it. On a stripped
  C++/protobuf program, 13 host and 2 IP rows went to noise.
- Triage no longer calls a data section packed code because its segment is executable (ARM links `.rodata`
  into the r-x segment): a section's kind decides, and permissions only for a section of no kind or data in an
  rwx segment. A large
  high-entropy data section gets its own hint (compressed or encrypted contents; `file_layout` or `carve` finds
  them), which is not a packing signal, so `triage_report` no longer sends such a program to
  `analysis_diagnostics`.
- First analysis of a large 32-bit ARM (or MIPS) program is several times faster: every function start's decoder
  rebuilt the round's instruction-set mode map, which now is built once per round and shared. A 17 MB armhf
  program's first analysis went from 24.5 s to 3.8 s (CPU 2 m 37 s to 12 s); `triage_report` alone takes 0.7 s.
- Discovery reads an odd ARM code pointer as Thumb code, so a Thumb function reached only through a pointer
  (glibc's `ldr r0, =main` for a Thumb main) is decoded as Thumb and found. Analysis version 18.
- `find_main` follows the `__libc_start_main` first argument on 32-bit ARM: glibc's ARM `_start` loads main from
  a literal pool into `r0`, which is now read (the Thumb bit cleared); a stripped non-PIE armhf glibc program gets
  main as a medium-confidence candidate. A PIE one, which loads main through the GOT, gets a limitation saying so.
- Device trees (`.dtb`, and U-Boot FIT images) open as images: `fs_list` lists nodes as directories and
  properties as files, each with its decoded value (strings, cells or bytes) as the note, and the layer notes give
  `model`, `compatible` and `chosen/bootargs`; `fs_extract` writes the raw values. `binary_info` and triage on a
  `.dtb` point at `fs_list` (a tree that does not parse keeps the byte-level fallbacks; `list_strings` still reads
  a tree's bytes). Names over 255 bytes and paths over 4096 are refused. The docs no longer imply `fs_list`
  reads TRX, MBR, GPT, FAT or UEFI containers.
- `endpoint_inventory` lists the images inside a scanned image under `nested_images`, each with the `inner`
  that reaches it (UBI volumes and OTA partitions included, however large; the first 50, with
  `nested_images_total`), and takes `inner` (CLI `--inner`) to scan their members: an update holding a zipped ext4
  rootfs is scanned in two hops instead of reporting 0 files.
- `list_strings` and `string list` read a file with no executable header (a decompressed kernel, a bootloader
  blob, a data dump) as its own bytes: strings by file offset, with the open error as a note. A 7.5 MB decoded ARM
  kernel, over the Raw size cap, answers in 0.6 s, its built-in command line included.
- Stripped x86 and x64 MSVC binaries get their runtime's function names: the bundled signature databases now hold
  the Visual C++ CRT and Universal CRT (CRT 14.29 to 14.40, and the UCRT of SDK 10.0.10240). On clang-cl builds against CRT 14.43
  and 14.44, which they were not built from, they name 56% of the runtime functions on the held-out builds with no wrong
  name (any public name of an address counts). On 294 binaries built with Microsoft's compiler and linker (a subset of
  the Assemblage dataset) they name 26% at precision 0.9945: 43 wrong names in 7,807 (see the known limits).
  - That subset was used to develop the rules that took it from precision 0.93 (743 wrong names), so its figure
    is optimistic. On 24 builds of Lua, SQLite and tinyxml2 by VS 2022's compiler (14.44), which the rules had not
    seen, the first rows scored precision 0.9716 (50 wrong names); the three kinds of wrong name there now have
    rules, so that figure after the fix is no longer a clean check (a rerun gives 0 wrong names in 1,543). On a
    fresh set the rules had not seen, 24 builds of miniz, pugixml and yyjson by the same compiler, the rows score
    precision 0.9986 (2 wrong names in 1,465), above the 99% target. The rules cost 5.4 points of recall on the
    clang-cl held-out builds (61% to 56%), still with no wrong name.
  - The Universal CRT rows come from one UCRT build, that of SDK 10.0.10240. On programs built against a newer
    UCRT (VS 2019 and 2022 with recent SDKs) they name about a tenth of the UCRT functions.
  - In an image that imports `ucrtbase`, `vcruntime140` or `msvcp140`, the runtime rows give no name only the
    matching static library defines, by any naming path (signature application, fuzzy matching, plugin triage).
    Other libraries' rows keep such names: a MinGW or Zig program's own `printf` is still named.
  - Exception funclets and handler stubs are never named.
  - STL template code in `std` is never named, since the program's own instances have the same bodies.
  - A body under 32 bytes that calls another function, and any deleting destructor, is named only when what it
    calls matches; a deleting destructor that calls only `operator delete` is not named.
  - Names with digits the compiler makes up (lambdas, anonymous namespaces) are never given: the digits change
    whenever the source file changes, and the corpus holds one UCRT build, so it cannot tell which would hold.
  The rows are SHA-256 hashes of masked function bodies and function names; no Microsoft code is included (see
  NOTICE). The x86 and x64 databases grow by about 1 MB.
- `rampage-eval pe-names` gains `--explain` (which lookup gave each name, its key and body length) and
  `--hash-entry` (score a candidate hashed-arm entry); `rampage-eval bundle --hash-arm` gains `--hash-provenance`,
  and `--replace <id>` to swap a bundled hashed arm in one gated change (a loss passes only with
  `--accept-loss "<reason>"`, recorded in the entry). A hashed arm already bundled must now be named.

- `function build-signatures` and the MCP `build_signatures` tool, given a 32-bit x86 COFF object (`.obj`) or a
  `.lib`, name functions without the x86 decoration (`_strlen`, `_f@4`, `@f@8` and `f@@8` give `strlen` and
  `f`). That is how x64, ELF and the bundled databases spell them. C++ names stay decorated.
- The same commands, given any COFF object or `.lib`, name every local (internal-linkage) C++ function by its
  procedure name in the object's CodeView records, with whitespace written `_`. That covers plain `static` and
  anonymous-namespace functions (`` `anonymous_namespace'::hidden_scale ``).
  - Previously such a function was named by its decorated symbol. That symbol carries a per-build hash (`?A0x…`),
    so it never matched another build. The new name is the one a PDB gives such a function.
  - Overloads now share one name: `static int f(int)` and `static int f(double)` both become `f`.
  - An object without CodeView records keeps the decorated names.

- DfuSe (`.dfu`) files are read: `carve` reports a `dfuse` candidate with its targets, each element's load address
  and file offset, and the DFU suffix's IDs and CRC-32 check (a plain DFU file's suffix is a `dfu_suffix`
  candidate). `file_layout`'s `dfuse_image` hint gives each element a `raw` selector at its load address
  (`cortex-m` with `vector_table: true` when it starts with a vector table) and no longer offers a
  compressed-component candidate 16 bytes off the payload; `binary_info` and the other raw-capable tools open a
  file of one Cortex-M element by path alone, and name the selectors otherwise.
- IFF-style chunked containers (`FORM`, `RIFF`, `RIFX`) are listed: `file_layout`'s `iff_container` hint gives
  every chunk's tag, offset, length and payload offset and the codec its payload starts with (a chunked update's
  `data` chunk is a zlib stream), and `carve` reports an `iff` candidate whose contents it marks.
- MIDI SysEx updates: `carve` reports a `sysex` run and `file_layout`'s `sysex_stream` hint gives its framing
  (message count, shared header prefix, commands, length distribution, the 7-bit payload, the checksum rule and a
  message counter) with `decode_file_range` arguments for the new `sysex` codec, which unpacks the payloads 8-to-7
  (MSB- or LSB-first high bits) or as 7-bit groups of 5 to 32-bit words. Messages too short for the framing are
  skipped, and a run over the 8 MiB decode input limit is given as parts at message boundaries. An effects unit's 10,004-message update
  unpacks to the 5,122,128-byte image whose CRC-32 its last message carries.
- The Raw cap for the natively decoded profiles (Cortex-M, ARM, MIPS, Xtensa) is 64 MiB, up from 4 MiB, and Intel
  HEX and S-record text up to 192 MiB: a 5.1 MB decoded DSP image and a 4.7 MB Intel HEX image were refused.
  Analyses keep their own budgets.
- `vector_table: true` looks past the base when no reset table is there: it reads an i.MX RT boot header (FlexSPI
  configuration block and IVT at 0x1000, whose entry is Reset) and searches the first 64 KiB for the table (one
  whose Reset is the IVT's entry, or a 128-byte-aligned one with empty reserved slots and more than three
  handlers), reporting where and how in `raw.vector_table.located`; with no table, the IVT's entry is the entry.
  A `vector_table` address, the base included, is read there only. An i.MX
  boot image whose entry is Thumb is named an i.MX RT boot header and given a `cortex-m` selector from the image
  start, and such a flash image (FCFB at the start, IVT at 0x1000) opens by path alone.
- Intel HEX and S-record text followed by bytes that are no record (a binary blob appended after the end record)
  is read up to the end record instead of refused (`raw.records.trailing_bytes` counts it, and a byte patch keeps
  it); a record anywhere after the end record is still refused. The base check takes
  an i.MX RT boot header's IVT address as the image's base, instead of suggesting a base from pointer votes.
- A Cortex-M Raw project whose reset path uses A/R-profile instructions (`mrc p15`, `cps` with a mode, banked
  `msr`, ...) warns that the image looks like Cortex-A/R code and says how to read it instead.
- `privacy_surface` and `dex_metadata` no longer list the AndroidX accessibility classes of nearly every app as screen
  capture: `AccessibilityNodeInfo.getText` counts only in an app with an `AccessibilityService`, and not in AndroidX.
- `dex_metadata` names the protection level of a permission the app declares (`signature|privileged`), where it gave
  the compiled number (`"2"`).
- `binary_info` says what a MIPS ELF was compiled for in `mips`: the ISA revision (`mips32r2`), the ABI, soft or hard
  floating point, extensions (`mips16e`, `dsp`, `msa`) and the processor family the header names. It reads files
  without section headers, such as OpenWrt's.

- `diff_firmware` no longer lists functions of large images as changed that only moved. It compares the listings of up
  to 40,000 functions per side (4000 before, past which every pair whose bytes differ counted as changed), reads a
  pointer in an Xtensa or Arm literal pool as an address where its bytes happen to spell text, knows the strings
  ESP-IDF leaves out of an image, and pairs like functions by their code where calls and neighbours paired them
  crosswise. Between two releases of an ESP32 firmware with 10,500 functions it lists 136 changed, 3,514 before.

- The C of an ELF image reads the addresses its loader fills in, where LLVM's linker leaves the words 0 in the file
  (x86-64, AArch64 and other `RELA` targets): a jump through a table of labels has its cases in such an image too.

- ESP8266 code: functions that only a table of pointers names (a command table's handlers) are found, and a function's
  literal ahead of its prologue no longer starts a false one. On three Tasmota builds 95 to 97% of the functions in
  the linker map are found, 88 to 93% before.

- `check_claim` on a run that stops at unmapped memory says how to give RAM (a `ram` region of the Raw project); it
  named `memory`, which writes only into memory that is mapped.

- The sorting functions of Rust's standard library decompile (`sort_unstable`, small slices): each round of the
  analysis moved a stack buffer lower where a loop steps back in the index and not in the pointer, until the time or
  memory limit. In a small function the C had a buffer of 124,852 elements instead. In a Rust Python extension, 6 of
  1,346 functions were lost to this, and decompiling all took about 5 minutes; it takes 8 seconds.

- x86-64 switches without a comparison before the table jump, which Rust and Clang leave out where an enum has no other
  values, have their cases in discovery and in the C. The table ends before the next one the program refers to or where
  its entries leave the function. The C had cases of the tables behind it, up to 167 in place of 6, or no switch ("Too
  many branches"), or the function failed with `Unavailable instruction`. The same goes for a switch whose comparison is
  too far from the jump for Ghidra. In two Rust Python extensions 27 functions have more of their code (one 4,105 bytes
  in place of 508), and 4 that failed decompile.

- Programs for macOS and iOS that call `time` decompile. The prototype given for `_time` did not parse, and every
  function failed with ``Expected a type at `{` ``: all of `bash` and `ssh`, for example.

- Functions that keep a vector's bytes in variables decompile where they failed with `Unable to find unique hash for
  varnode`: more than 8 of them changed at one instruction, as in Rust's substring search (`str::contains`).

- For an ESP8266 image with a small loader at 0 and the application at 0x1000 (Arduino's eboot, as in Tasmota), the
  hint for opening it names the application too. It named the loader alone, and `file_layout` and `diff_firmware` took
  the application for the bootloader; `diff_firmware` now has `esp:bootloader` and `esp:app`.

- A decompiler or plugin worker ends when the process that started it is killed by a signal. It went on for as long as
  its function took.

- The literals of a Go program that another linker linked as position-independent (with cgo) are told apart by the
  string headers in its data. Those pointers are 0 in the file, and the addresses in the relocation records were not
  used.

- The same holds for AArch64: switches without a comparison before the table jump have their cases. The C had cases of
  the tables behind it, or "Treating indirect jump as call" in place of the switch. `<ErrorKind as Display>::fmt` of
  `regex_syntax` has its 34 cases and 228 lines, up from none and 11, and `fillAMDGCNFeatureMap` of `clang-format` 1,160
  lines, up from 30. On x86-64 and AArch64 such a table ends with its section as well.

- Small functions with a switch no longer end with `decompiler worker memory exceeds 1073741824 bytes`. Ghidra read the
  table past its end and followed the targets it found there into other functions, and the tables of those further on,
  before the known cases replaced them. It now stops at the first such table. With this and the next two changes, 4 of
  7,061 functions in an AArch64 `rustup` do not decompile, down from 37.

- A stack slot that Ghidra splits again in a later pass, such as a Rust enum whose tag and payload are written apart,
  keeps every write. The C could read old bytes in place of those written last, or put the old upper half of a value
  back after each write (`rustup`'s `TarGzPackage::new` has 2,816 lines, down from 11,360), and some functions ended
  with `Overlapping input varnodes`. After such an error a worker could also crash with SIGSEGV.

- Functions that read a stack slot they never set in several ways, some of them through pointers that are on the stack
  themselves, no longer end with `Overlapping input varnodes`.

- Functions with a large frame that probe the stack in a loop, as Rust and Linux distributions compile them
  (`-fstack-clash-protection`), have their local variables on x86, x86-64 and AArch64. Behind the loop the C computed
  every stack address from an unknown pointer, and on x86 it stored the return address of every call.

- The same for frames that a function of the compiler's runtime probes (`mov eax, N; call f; sub rsp, rax`), whether it
  has a name (`__rust_probestack`, `___chkstk_darwin`, `__chkstk`) or not: 24 functions of the x86-64 `ssh` of macOS.

- A function that ends in a jump through a table of functions (`return table[n](x);`) shows that call. The C was a
  `switch` with the code of every function in the table, and `libaom`'s `av1_lowbd_fwd_txfm_neon`, 13 instructions long,
  ran into the memory limit.

- In files without symbols, a function that nothing calls and others only jump to shows as a call where they do, if it
  starts by making a frame. The C went on with its code instead, and with that of the functions it jumps to: in a
  stripped `vim` for x86-64, 328 of 6,740 functions change and have 14,352 lines, down from 47,684.

- A function that calls one of more than 65,536 p-code operations decompiles without following that one for its
  parameters and results, and says so in a `WARNING`. Doing it could run into the memory limit, however small the
  caller.

- A function that loads a stack slot between two tests of the same condition and stores it to another one no longer
  fails with `Conditional execution: Illegal op in iblock`.

- `function decompile` takes the limits of its worker process, for the few functions that need more than 30 seconds or
  1 GiB: `--timeout-ms` and `--memory-mib`, also with `--all`.

- `diff_firmware` pairs changed functions that nothing unique identifies by how alike they are (`similar_body`), and
  functions that call themselves by their code, instead of listing both versions as added and removed. Between
  MicroPython 1.25 and 1.26 for the ESP32, 183 functions are wrongly listed as added, down from 2,111.

- Code that an ESP image splits between two segments, as MicroPython 1.24 for the ESP32 does, reads as one: the listing
  and the discovery of the function across the border stopped there, at an instruction reported as `(bad)`. Raw regions
  given in the order of their addresses, without gaps between them, read so too.

- What a function decompiles to no longer depends on what was decompiled before it in the same process, on every
  architecture as on Cortex-M: a global another function had read as 8 bytes showed as `xRam3000._4_4_` instead of
  `xRam3004`, and variables held in two registers could swap their numbers. Of 1,255 functions in `zsh`, 6 changed.

- AArch64 functions that give their frame back with `add sp, sp, #n` and end in a jump to another function show the
  call. The C went on with the code of that function instead. In `ripgrep`, 272 of 8,232 functions change, and
  `Buffer::set_color` of `termcolor` has 116 lines, down from 8,527.

- Functions of 32-bit Windows programs that only a relocated word names, in data or in an instruction, are found without
  symbols, and so is what only they reach: the C runtime's initialisers, callbacks, methods. A function reached only by a
  jump counts as one where it makes a frame of its own. Of 5,608 functions in eight programs linked with the static
  runtime of Visual Studio 2022, 225 are missed, down from 1,075; of those left, half are referred to by nothing.

- 25 names of static functions in 32-bit Windows programs keep the underscore they start with (`__scrt_common_main_seh`,
  not `_scrt_common_main_seh`), and `function build-signatures` no longer takes it off such functions of a `.lib` or
  `.obj`. With the functions discovery finds now, 65% of the C runtime's functions in 32 such programs get their name,
  up from 55%.

- ESP8266 and ESP32 images: functions that a single pointer in a record names are found, and constant objects, literals
  and code in the middle of a function are no longer listed as functions. Of a MicroPython 1.24.1 image for the ESP8266,
  96 of 3,168 functions are missed (230 before) and 11 listed starts are false (124 before); `diff_firmware` between
  1.24.0 and 1.24.1 lists 5 functions as added and 8 as removed (90 and 144 before).
- Xtensa: a linear sweep over bytes that are no instruction could stop moving where a multiple of 256 bytes was left.

- Raw selectors: a selector the session opened before is found by the file's length, times and inode, so an image with
  `decode` is no longer read and decoded again on every call. `inspect_data` reads the session's Raw project: names
  given with `rename` work in its `at`, and a selector over 16 KiB is no longer refused.

- `integrity_checks` on ELF32 firmware finds checks over the flash image that cover the initial values of `.data`: the
  sections are searched at their load addresses too, reported with `space: load`, run through the image's own routine,
  and fixed after the checks whose values they cover.

- A full annotation log is compacted instead of taking no more edits: it keeps each annotation's current value, and the
  edits it replaces move to `<log>.history`. Earlier 1.x versions read a compacted log. A log that once held patches or
  typed data also no longer stops opening after some 2,000 names.
- Imported peripherals of an annotation log that was replaced on disk are dropped with its other annotations, and a log
  replaced by a longer one under the same file number is read from its start.

- `diff_builds` pairs functions as `transfer_annotations` does, by strings and calls as well as names and hashes, so it
  finds the changed functions of stripped builds instead of listing them as added and removed. Between stripped builds
  of zlib 1.2.13 and 1.3, 2 functions are left unpaired on x86-64 and 1 on AArch64 (10 and 12 before). Each pair says
  what made it and how sure it is, and an unpaired function says when its evidence fits several. The section
  "Functions matched by name only" is now "Functions matched, bodies not compared".

- Compressed archives and images (`.tar.gz`, `.tar.xz`, `.cpio.gz`, `.img.zst`; gzip, xz, bzip2 and zstd) are read as
  the image inside them by `fs_list`, `fs_extract`, `endpoint_inventory`, `diff_firmware` and member paths
  (`rootfs.tar.gz::bin/busybox`), also nested in another image. They had to be decompressed first.

- `build_signatures` on 32-bit ARM code writes the hash scheme the bundled firmware signatures use, which leaves out
  the addresses in a Thumb function's literal pool and tells functions with the same body apart by what they call.
  Between two firmware programs sharing zlib and newlib, 106 of 210 functions are named on a Cortex-M4F (92 before)
  and 133 of 215 on a Cortex-M0 (118). Older databases keep working.
- A database built from a static library names functions whose bodies differ only in what they call, by the names of
  their callees. Its pattern records matched both, and so neither was named.

- Objective-C methods of Swift classes read with the Swift name of the class: `-[Calculator.AppDelegate init]` for
  `-[_TtC10Calculator11AppDelegate init]`, in function lists, `xrefs`, `objc_sends` and decompiled-C comments. Either
  name finds the function. `language_metadata` gives classes a `swift_name`, `objc_sends` a `receiver_swift_class`.
- Objective-C sends know the class of many more receivers: instance variables, properties, constant objects, what
  well-known framework methods and the binary's own functions return, variables captured by blocks, and values kept in
  stack slots. In eight macOS applications about two thirds of the sends now have one, up from 40%. `objc_sends` names
  the new sources `ivar`, `property`, `declared`, `returned`, `capture` and `constant`.
- A send to a framework class is no longer called `framework` when a category in the binary on one of its superclasses
  has the method (`+[NSWindow(Extras) …]` sent to `NSPanel`).
- `rampage language objc-sends`, `data types get` and `function evaluate` print results over 60,000 characters whole;
  they failed with "EOF while parsing a string".
- Windows ARM64 programs are read like x64 ones: the exception directory gives the function starts (a stripped program
  with 3,462 entries went from 516 functions found to 3,928), and C++ vftables, try/catch tables and virtual call
  comments work.
- `exception_handlers` reads the `__try` scopes of 32-bit x86 programs (`_except_handler3`, `_except_handler4`) and of
  programs that link the C runtime statically, on x64 and ARM64. x86 scopes have a nesting `level` in place of a code
  range.
- In x64 and ARM64 Windows programs the address a `catch` block resumes at no longer becomes a function of its own; the
  code belongs to the function around it again.
- `get_type` finds C++ types nested in classes in DWARF (`geo::Tree::Node`, member typedefs included), follows types
  that `-fdebug-types-section` puts in type units (DWARF 4 `.debug_types` and DWARF 5), and reads sections compressed
  with zstd. DWARF type names are now given with their namespaces and classes.
- `import_debug_types` works on large programs. The new `types` argument imports the DWARF types you name with
  everything they use and the functions that take them, parameter names included; without it, a file past the
  whole-file budgets gives the types that fit in place of nothing. Bit-fields, unnamed members, base classes and
  records known by name only are imported too (see [debug types](docs/debug-types.md)).
- Decompiling a function whose callers or callees have a signature no longer waits for a very large neighbour, which
  could take the whole time limit and fail the request, and is several times faster after a type import.
- `type import-debug` (`import_debug_signatures`) reads compressed DWARF sections and files with type units.
- `identify_functions`, `triage_report` and `lock_mechanisms` answer three to six times faster on large programs, with
  the same results: on a 110 MB Mach-O 0.7 s in place of 4.4 s, 1.9 s in place of 5.6 s and 3.3 s in place of 15.7 s.
  They use several cores, and Sleigh instruction decoding, which `evaluate_function` and the register access scan use
  too, no longer rebuilds its caches for every instruction.
- The desktop UI opens a file on an Assessment page in place of the Triage tab: format, toolchain and packer
  signatures, packed code, where to start, likely capabilities, library matches, hashes and sections, with the network,
  persistence, privacy, cryptography and lock reports on request. The page can be saved as Markdown or JSON
  (see [desktop UI](docs/desktop-ui.md#assessment)).
- The desktop UI shows what a file that is no executable holds: the files of filesystem images and archives as a tree
  whose executables open with a click, the manifest and native libraries of an Android package, embedded executables, a
  map of the bytes, and one-click opening of firmware whose processor and address the file tells
  (see [desktop UI](docs/desktop-ui.md#files-that-are-not-executables)).
- A Findings tab in the desktop UI shows what agents recorded with `record_finding`, with the evidence of each entry.
- ELF files packed with UPX are reported as such; only packed PE files were.
- Strings, certificates and constant tables that lie across two adjoining segments of an ESP image are found whole.
- `carve` lists compressed components that only a header describes (`container_records`: the length beside a checksum
  or the decoded size, verified), and they and `file_layout`'s candidates carry the `decode_file_range` arguments that
  were tried and reproduce the stated size.
- Stripped 32-bit ARM images: functions that others only ever tail-call (`b.w strtod` at the end of `atof`) are found
  as functions of their own, with the functions only they call, instead of being shown as part of their callers.
- Stripped 32-bit ARM images: functions nothing refers to are found in the gaps between the others, where all the code
  there reads as one function's (the parts of a C library that come along with the ones a program calls). In two test
  programs with newlib and zlib, 6 of 280 and 1 of 298 functions are missed now; 87 and 72 were.
- `binary_info` lists CRC routines no other code reaches, and their callers, in a Cortex-M image's `raw.starting_points`
  however discovery found them.
- Library functions of Cortex-M firmware are also recognised where GCC 10.3 or 11.3 built it, in STM32CubeMX projects
  (ST's FreeRTOS 10.3.1 in CubeMX's default configuration, and the CMSIS-RTOS2 functions such as `osDelay`), and with
  FreeRTOS on Cortex-M7 and Cortex-M33. In four CubeMX test programs 696 of 819 library functions are named (291
  before), in three built with GCC 11.3 706 of 959 (428); no name is wrong.
- Signatures of Thumb functions no longer hold the addresses a `movw`/`movt` pair builds, so databases made with
  `build_signatures` from clang-built firmware match the same code where its data lies elsewhere.
- Library functions of Raspberry Pi Pico firmware (RP2040 and RP2350) are recognised: the Pico SDK 1.5.1 and 2.2.0, its
  assembly included. In three test programs built with SDK 2.1.1, 555 of 799 library functions are named; no name is
  wrong. A function the SDK puts in the place of a C library one has the name it replaces (`printf`).
- Nordic's nrfx peripheral drivers are recognised in nRF51, nRF52, nRF53 and nRF91 firmware (nrfx 1.8.6, 2.11.0 and
  3.5.0). In four test programs built with other nrfx releases, 665 of 889 library functions are named (483 before).
- picolibc, the C library of Zephyr and nRF Connect firmware, is recognised, as Zephyr's SDK ships it and as other GCC
  releases compile it. In three test programs built with Zephyr SDK 0.17.0, 525 of 660 library functions are named
  (326 before); in two with GCC 13, 337 of 432.
- NXP's MCUXpresso peripheral drivers (SDK 2.11 and 2.16) are recognised in Kinetis, LPC and i.MX RT firmware. In
  three test programs built with SDK 2.13, 636 of 766 library functions are named (376 before), none wrong.
- More library functions of Cortex-M firmware are named from their callers, where training holds several versions of
  the caller and what its callees do tells them apart.
- `query_debugger` and `runtime debugger query` list the call stack of a thread in a stopped LLDB session
  (`list_frames`), each frame with its module's UUID and the address in that module's image.
- Giving a function a signature (`set_signature`) no longer makes it fail to decompile with "Unsupported native callee
  hint" or "Unsupported native hint": a type that a neighbouring function does not take is left out, with a limitation
  in the result. Of 80 functions given a result type in a Cortex-M0 image, 6 failed. A signature naming a structure the
  decompiler made up (`astruct_…`) is still refused, and the error now says what to use instead.
- `build_signatures` databases also match A32 (32-bit, non-Thumb) ARM functions in a program linked at other
  addresses: the addresses in literal pools, `movw`/`movt` pairs and switch tables no longer count, and functions that
  differ only in what they call are told apart. Of 296 newlib functions two programs share, 218 are named (191
  before). A database built before keeps working; build it again to gain this.
- A database that `build_signatures` makes from a program no longer names a function after a twin that calls something
  else, such as `fprintf` after `fiprintf` or `calloc` after `realloc` where the program holds only the second: the
  database records what its functions call, and a contradicted name is withheld. On 32-bit ARM, four or five
  instructions around a global (`counter++`) no longer name a function either. In twelve pairs of test programs 17 of
  19 wrong names go, and 14 of some 1,200 right ones. Build a database again to gain this.
- Signature databases built from MIPS programs and libraries match functions in programs linked at other addresses:
  the `lui`/`addiu` pairs that hold addresses and offsets from `$gp` no longer count, and functions that differ only
  in what they call are told apart by it. Between statically linked musl programs of one toolchain, 154 to 159 of 235
  shared functions are named, 81 to 93 before. Databases built before keep working; build them again to gain this.
- Stripped MIPS32 images: functions that others only ever tail-call, and those nothing refers to, are found, as on
  32-bit ARM, and a `jal` into code the function also jumps to is a call (`frexp` calls itself). In six statically
  linked musl programs 3 to 14 of some 250 functions are missed now, 27 to 65 before; the found ones no longer span
  their neighbours.
- `list_functions` lists entry points inside encrypted or packed code by address and name (`unexplored_code`, up to 32
  of those the filters select) instead of only counting them.
- Linux system calls read as calls in the C, `sys_write(1,"ready",5)`, with the kernel's names, parameters and
  register rules on x86, x86-64, ARM, AArch64, MIPS, PowerPC and RISC-V. Before, the call's number or its first
  argument read as its result, a buffer the kernel fills read as it was before, and code behind `exit_group` ran on
  into the next function. A call whose number the code does not fix is `sys_call(number,…)`; on MIPS and PowerPC,
  `__syscall_failed()` is the kernel's error flag.
- RISC-V: calls through `auipc` and `jalr`, as code linked without relaxation makes them, no longer lose arguments
  that are another call's result.
- Stripped AArch64, x86, x86-64, RISC-V, PowerPC and 64-bit MIPS ELF images: functions that others only ever
  tail-call, and those nothing refers to, are found, as on 32-bit ARM, also without unwind tables. In a statically
  linked musl program 109 of 110 functions are found on AArch64, 12 before; all 100 on x86, 12 before; all 98 on
  x86-64, 92 before; 170 of 175 on RISC-V, 153 before; all 101 on PowerPC, 14 before; and 114 of 116 on MIPS64, where
  the code behind musl's entry point was not found at all.
- A function whose only way on is an endless loop around a system call, as `exit` ends in musl, is known never to
  return, so code that calls it no longer runs on into the next function.
- Fewer places inside functions are listed as functions of their own. The `.eh_frame` table of an ELF image now says
  where none can start, as `.pdata` does for Windows; a constant that position-independent ARM or MIPS code adds to
  its own address no longer counts as a code pointer; nor do constants among ARM code that it loads into vector
  registers or by an index. A C++ program compiled without optimisation had 1,230 of them on ARM and 3,620 on MIPS,
  25 and none now.
- PowerPC64 (ELFv2) functions are found at their first entry only. Calls within an image enter 8 bytes on, and each of
  those places was listed as a function of its own, so calls had no names: 39 of 99 functions of a static musl program
  were split so. The decompiler knows r2 and r12 at entry, and r2 behind calls of imports: strings, data and imports
  have their names, `puts@plt("none")`, where offsets from `in_r12` or a stack variable stood, in stripped shared
  libraries too.
- Functions return what their callers read, on x86, x86-64, AArch64, ARM, MIPS, PowerPC and RISC-V. One that also
  stores its result read as `void` (`new->items = p; return new;`), as 33 of 1,200 functions of `tmux`, 15 of 150 of an
  OpenWrt program and 30 of 250 of an ARM C++ one did, and so did one that ends with a jump to a function returning two
  registers. One that only leaves something in the second register (`rdx`, `x1`) read as returning twice as much; where
  its callers use the first register alone, it no longer does.

- A MIPS load or store with `$zero` as its base is one at a fixed address (`xRam00000000 = 0`, how musl crashes on a
  corrupted heap). It read as one through a pointer from the caller, `*in_zero = 0`.

- Statically linked MIPS programs of position-independent code (any that links a `libc.a` built so): what their global
  offset table holds is known, as no dynamic linker changes it. Functions called through it, `__stack_chk_fail()` for
  one, read by name rather than as `(*pcRam00234910)()`, strings as strings, constants as their values, and the switches
  of `sysconf` and `nl_langinfo` are recovered.
- A named constant that holds an address, musl's `FILE *const stdout`, reads by its name where read-only data folds (ARM,
  MIPS, Cortex-M firmware and object files) rather than as that address.

- Calls with a format string show their arguments in ARM64 programs for macOS and iOS: `printf("%s: %d\n", name, n)`
  read as `printf("%s: %d\n")`, as Apple's convention passes them on the stack. The format string says how many there
  are and which are 32 bits wide; those of `sscanf` are pointers. None of 446 calls with one in `xz`, `tmux` and `zstd`
  had them all, nearly all do now, and functions that only pass a parameter on to such a call have that parameter.
- So do those of programs for Linux on x86, x86-64, ARM64, 32-bit ARM and 32-bit MIPS. A double on ARM and MIPS takes an
  even register and the next: the one passed over was shown as an argument (`printf("%g %s", param_2, low, high,
  param_1)`), and the double as two. On x86-64 and ARM64 an argument the caller also uses for something else was missing.
  `__printf_chk` and the others that `_FORTIFY_SOURCE` puts in place of `printf`, `asprintf`, `syslog` and glibc's
  `__isoc99_sscanf` have their prototypes. Of the calls with a format string in Debian's `xz`, `gzip` and `bc`, all 120
  for `amd64` have what it asks for in place of 87, all 149 for `arm64` in place of 83, 124 of 127 for `armel` in place
  of 94, 179 of 186 for `mipsel` in place of 158, and 98 of 99 for `i386`, whose calls showed no format string.
- And so do those of programs for Linux on RISC-V and 64-bit little-endian PowerPC. A call through `auipc` and `jalr`
  showed no argument after the format string.
- And those of 32-bit PowerPC programs, with floats in registers of their own or, for processors without any, in pairs
  of core registers: of 499 calls in fourteen programs of OpenWrt and Debian 497 have what the format asks for, before 404.
- Import stubs in PowerPC programs linked by LLD and not stripped are `printf@plt`, as elsewhere, not `__plt_printf` or
  `00000000.plt_pic32.printf`.
- `fmv.x.d` and `fmv.x.w` on RISC-V read as a move of the register they name. Ghidra's specification has them read
  another place, so each `double` passed to `printf` was an `in_register_00000500`.
- Arguments on the stack in 64-bit little-endian PowerPC code start 96 bytes above the stack pointer, as ELFv2 has them,
  not 112 as in ELFv1: the first two were missing.
- 64-bit little-endian PowerPC code is read with VSX instructions, which compilers use for any of it: the functions that
  had one ended in `halt_baddata`, 74 in Debian's `xz`, `gzip` and `bc`, now 1.
- A function of position-independent 32-bit PowerPC code is no longer split where it asks for its own address (`bl` to the
  next instruction) and reads it many instructions later, as musl's `printf_core` does.
- Imports have their names in 32-bit PowerPC programs, whose linkers put the stubs among the code (`printf@plt(...)` in
  place of `sub_10868(...)`): all 441 in OpenWrt's `busybox`, `jshn` and `uci`, and all 668 in Debian's position-independent
  `bc`, `gzip`, `patch` and `xz-utils`. Constants, strings and variables such code reaches by a table of addresses
  (`.got2`) read as what they are, not as `*(int4 *)(iRam00010614 + 0x863c)`.
- `isel` no longer ends a PowerPC function in `halt_baddata()`: Ghidra's variants for 32-bit and for big-endian 64-bit
  code lack it, and code for e500 and POWER7 is full of it. Nine of OpenWrt's `powerpc_8548` programs had 971 such
  functions and have 5.
- The entry point of 32-bit PowerPC programs that use musl reads to its end: it calls over a word (`bl 1f; .long ...;
  1: mflr r4`) to take its address, which ended the function there and made another of the rest.
- Big-endian 64-bit PowerPC programs of the ELFv1 ABI: a pointer to a function there is the address of a descriptor
  (`.opd`), so the entry point, function symbols and callbacks led to data. They lead to the code now (`signal(2, on_signal)`),
  and import stubs have their names. In Debian's `bc`, `gzip`, `patch` and `xz-utils` for `ppc64` all 385 imports are
  named, none before; 2 functions end in `halt_baddata()`, before 277; and 244 of 245 calls with a format string have
  what it asks for, where none showed one.
- SPARC and m68k programs are analysed past their entry code: calls to absolute addresses, imports' stubs, and what the
  offset table names, which SPARC functions find through `%l7` and m68k ones through an address register. The cases of
  switches are followed, and functions that only relocated data names are found. Debian's `xz` for SPARC has 250
  functions in place of 12, and for m68k 261 in place of 10. In decompiled SPARC code a call's result reaches what uses
  it, strings and globals have their addresses, and each call no longer brings a warning about a removed block.
- MIPS, PowerPC, RISC-V, SPARC and m68k: an address that code keeps in a callee-saved register is still known after a
  call, and so are the data and functions referred to through it. On m68k, whose compilers keep a function's address in
  a register to call it again (`jsr (a2)`), 289 calls more have a target in the largest functions of Debian's `xz`.
- Decompiled C keeps what a function writes to global variables before or in a loop that never ends, as fault handlers
  do (`fault = 7; for (;;) {}`). It left such writes out, and the function's parameters with them, so that callers did
  not show the message they pass either.
- The address of a named global reads as `&name` in C where it is passed, stored, returned or compared:
  `bus_retry(&sensor_bus)`, `sscanf(text, "%ld", &count)`. It was a number. Names are the program's symbols and those
  an analyst gives; only addresses that the code makes count, not equal numbers.
- RISC-V, MIPS, PowerPC, SPARC, s390x and m68k: a switch is followed whose index no instruction compares, as each path
  gives it a constant (`li t4, 7`) or a masked value. That finds the cases of three more in `lrzip` for RISC-V.
- A function that only loops is known never to return when the code of a caller ends at its call, or another function
  starts there. Start code that ends in such a call decompiles now ("Unavailable instruction" before), and code no
  longer seems to go on behind calls of firmware's assertion handlers.
- ARM, AArch64 and RISC-V: the C names the variables that position-independent code reaches through the global offset
  table, `uRam00000000000291c8` in place of `*puRam0000000000025fb8`, which is the table's word. In Debian's `gzip` for
  AArch64 520 such words were shown, now none; constants of read-only data read as their values there too.
- RISC-V: a call through a slot of the offset table that holds one of the program's own functions names it in C, in
  place of `(*pcRam000000000003df30)(...)`, also through the short `c.jalr`; the slot's address comes from its relocation. So
  do the references to data through such slots, 67 more in the largest functions of Debian's `patch`.
- MIPS: the C of a lazy-binding stub (`calloc@plt`) is a call of its import, with parameters and result, as elsewhere.
  It ran on through all stubs behind it, which made 42% of the C of Debian's `xz` for `mips64el`.
- More switches are followed on MIPS, PowerPC and RISC-V: those that two paths reach which each compare the index, and on
  MIPS and RISC-V those whose index is a signed `char`. The C of `nstrftime` in Debian's `patch` for `mips64el` has 1,190
  lines in place of 195. On MIPS a register is also still known after a branch or a trap has compared it.
- m68k: a `switch` is followed where the address of its table comes from the offset table, in a data register too, and
  across calls: the one of the escapes in strings of Debian's `bc`, with 25 cases. So is one whose index is compared in
  memory (`cmpi.b #32, (a2)`) and then loaded from there.
- ARM: an address that code forms under a condition (`ldrne r0, [pc, #84]`; `addne r0, pc, r0`) is referred to there,
  and one that it may have stepped on (`addeq r2, r2, #4`) before loading from it is no function.
- AArch64: the bound of a `switch` is found where the code masks the index twice, once for the comparison and once for
  the table (`and w10, w9, #0xff`; `cmp w10, #4`; `and x9, x9, #0xff`).
- MIPS: a call through a register that each path to it loaded with the same function is a call of that function, not one
  through a pointer. Functions that end in such a call of `exit` are known not to return, and the C of their callers no
  longer runs on into the function behind them. Debian's `lrzip` for `mipsel` shows a sixth more code, as `switch`
  tables whose address is kept across calls are followed there too; `patch` has 15 functions more.
- MIPS: the C of a function that ends in a call of an imported function that never returns, as `__stack_chk_fail`, stops
  there. It ran on into the functions behind it, one after the other: the C of Debian's `xz` for `mips64el` is a quarter
  shorter, and takes 3.5 seconds instead of 21.
- MIPS16e: the calls in the cases of a `switch` that go through a copy of the global pointer are calls of their
  functions, and have their arguments.
- 64-bit MIPS programs: `switch` tables are followed, and with them the code only their cases lead to: a third more of
  Debian's `bc`, a fifth more of `lrzip`. Also there and on PowerPC: tables whose address or index is kept in the stack
  frame, a `switch` with a case for each value of a byte, and one that returns at once where the value is out of range.
- The decompiler gets the cases of every `switch` that discovery followed, and shows them where it finds no table itself
  ("Could not recover jumptable" before). In 71 Debian and OpenWrt programs that brings back 34 switches, most of them
  on 64-bit PowerPC and m68k; the one of `bc`'s parser of input among them.
- Switches that mask their index, with a comparison of the masked value or none, are followed on PowerPC,
  z/Architecture, RISC-V, SPARC and m68k: 20% more of the code of Debian's `lrzip` for `ppc64el`.
- Decompiled SPARC code ends at calls to `exit`, `__stack_chk_fail` and other imports that never return, where it went
  on into the functions behind them.
- Functions nothing refers to are looked for in SPARC and m68k programs too, and switches that compare the low byte of
  their index are followed there: Debian's `bc` has 194 functions in place of 114 for SPARC and of 120 for m68k.
- A `switch` in a loop is followed where one of its cases ends in a call that never returns, on every architecture: such
  a call no longer passes what it changes on to the code behind it.
- PowerPC, RISC-V and z/Architecture switches are followed, so what only their cases call or refer to is found, and
  position-independent 32-bit PowerPC code finds its strings, globals and callbacks through `r30`. OpenWrt's `dnsmasq`
  has 318 functions in place of 6, as its `main` is named only there.
- More functions that nothing refers to are found in stripped programs: the search goes on behind functions with a
  `switch` and behind calls that a linker has put `nop` after. OpenWrt's `busybox` for PowerPC has 1,428 functions in
  place of 1,058, and its `libcrypto` 9,854 in place of 7,801.
- Data is no function in an ELF file without section headers when it lies behind the code (behind `DT_FINI`): OpenWrt's
  `busybox` for `powerpc_8548` had 583 functions made of tables and strings, `uci` 31 and `jshn` 18.
- Calls of imports in MIPS programs that are not position-independent have the import's name, `printf@plt(...)` in place of
  `sub_20670(...)`: the first name was on the header of the stubs, and the others 4 bytes before theirs.

## 1.22.1 (2026-12-05)

### Fixes

- GCC builds (Linux): a callee whose derived prototype could not be locked left a stale entry behind, and a later
  decompilation that set that callee aside failed with `decompiler: map::at`. The C++14 shim recorded the lock
  before computing it, an order GCC chooses and clang does not; it now computes first. A callee type shape that
  failed to collect could likewise leave an empty shape cached. Seen on Linux ARM64 since 1.21.0.

## 1.22.0 (2026-12-05)

### Shared class types

- New `recover_classes` tool (types group) for C++ objects, or any object a stripped binary passes around. It
  decompiles every function of up to 1,000 instructions, groups parameters that hold the same object (one passed
  unchanged to a direct callee is the callee's parameter too), and merges the fields each function reads or writes
  into one layout per class, named `aclass_<entry>_<register>` after its lowest parameter. With `apply` it writes the groups as one undoable batch
  (annotation field `class_parameters`), replacing earlier ones, and decompilation then types every grouped
  parameter with its class's structure, as evidence below analyst types. On the class-layout eval's development builds (tinyxml2 and jsoncpp, x86-64 and
  AArch64, O0 and O2), parameters sharing their class's type rose from 234 to 1,257 of 3,593, and the members a
  parameter's type holds from 23% to 45% of its class's; a base class's methods take its derived classes' fields
  too. See
  [type propagation](docs/type-propagation.md#shared-class-types). `class_headroom --path classes` scores it.
- `recover_classes` links virtual methods through their class's vtable, found from the binary's RTTI (Itanium
  typeinfo, MSVC complete object locators): every method a class's vtable lists takes the object as `this`, so they
  share one type even when none calls another, and that type is named after the class (`tinyxml2::XMLNode`; `rtti`
  in the report, with `vtables` and `virtual_methods` counts). On the same development builds, parameters sharing
  their class's type rose to 1,600 (from 1,257) and the members a parameter's type holds to 52%; on Box2D O2, never
  tuned on, from 251 to 399 of 1,369.
- `recover_classes` types class fields: a pointer when some method dereferences or calls its value, a pointer to
  another recovered class when the value is passed to that class's methods (`this->next` of a list node reads as
  `Node *`), and the vtable pointer at offset 0 (`code **`, so a virtual call reads `(*param_1->field_0x0[2])()`)
  when a method calls through it or the class has RTTI virtual methods (`pointer`, `points_to` and `vtable` in the
  report). On the development builds 2,633 of 4,820 pointer members are declared pointers and the vtable pointer is
  declared at 702 of 1,550 positions of classes that have one, never where none is; on Box2D O2, 187 of 516. Each
  pointer-to-structure parameter's `pointee_fields` show the declared type and, under `use`, this function's own
  evidence; a parameter's `vtable` flag marks a call through its first word.
- `recover_classes` joins constructors and destructors to the class whose vtable they store in their object's first
  word (`constructors` in the report), keeps classes the RTTI tells apart in separate structures (a derived
  constructor calling its base's no longer merges the two; a base's non-virtual method its derived classes call goes
  to the base; under single inheritance a derived class takes its base's pointer fields), and sizes a class by the
  scalar `operator new` that most often allocates its objects, when the allocator is named (`allocations`). On the
  development builds 1,609 of 3,593 parameters share their class's type, type fields outside their class fall from
  3,674 to 2,697 and the vtable pointer is declared at 772 positions; on Box2D O2, 435 share their class's type and
  fields outside it fall from 247 to 138. Sizes rarely come from `operator new` there: these libraries allocate
  from their own pools.
- Decompilation results carry each pointer parameter's first-word vtable stores (`first_word`), a structure
  parameter's size (`pointee_size`), and for a call returning a pointer from a constant size the object it makes
  (`calls[].object`: size, the callees' parameters it is passed to, its first-word vtable stores).
- Decompilation results carry each pointer-to-structure parameter's fields (`signature.parameters[].pointee_fields`)
  and, where the call's prototype maps it, the storage each call argument is passed in
  (`calls[].arguments[].parameter_storage`).
- The decompiler worker takes batch requests (several functions, each with its own time limit, structured results
  only), and Ghidra's action loop can stop a decompilation at a deadline (`rampage_decompiler::with_time_limit`).
  Worker protocol 20; `DECOMPILE_CACHE_VERSION` 8, so stored decompilations are redone.

### MSVC exception tables

- `exception_handlers` decodes x64 `__CxxFrameHandler4` tables (cl.exe's default since Visual Studio 2019 16.3),
  also behind `__GSHandlerCheck_EH4`, as `cxx_frame_handler4`: try blocks with code ranges and typed catches, and
  cleanups, where a destructor action names the destructor itself with its object's frame offset (`kind`,
  `object`). A statically linked handler is recognised when every table it names decodes. The funclets and
  destructors seed function starts: on Notepad++ 8.6.9 x64, 2,076 more functions (leaf cleanup funclets with no
  unwind entry, mostly). Every function's unwind actions, try blocks, catches, start and try code ranges match an
  independent decoder's on the static C++ runtime and on Notepad++ ([plan](docs/plans/2026-12-05-msvc-fh4.md)).

### Swift names

- Swift symbols and imports are demangled wherever C++ names are (function names, `language_metadata` and
  `rampage language inspect`), in the short form `swift-demangle --simplified` prints (`closure #1 in
  foo()`, `protocol witness for ParsableArguments.init() in conformance Math`); where two functions' short forms
  collide, their names take the full form. The new crate `rampage-swift-demangle` is a Rust port of the Swift
  project's demangler at swift-6.4.2-RELEASE (Apache-2.0 with the runtime library exception, credited in NOTICE),
  with a resolver hook for the symbolic references of Swift metadata. On the Swift corpus (8 builds, 59,347 names)
  every name demangles, equal to `swift-demangle --simplified` and to `swift-demangle` for all of them. The old
  Swift 1-3 mangling (`_T` without `0`) stays mangled ([plan](docs/plans/2026-12-05-swift-metadata.md)).

### Swift metadata

- Mach-O Swift metadata (`__swift5_types`, `__swift5_fieldmd`, `__swift5_proto`, `__swift5_protos`, arm64 and
  x86_64) is read: `language_metadata` reports under `swift` the image's type, conformance and protocol counts and
  one page of one list, chosen with the new `swift` argument and paged with `offset`/`limit`: types (kind, full
  name, generic parameters, superclass, fields with their types, metadata accessor), protocol conformances (type,
  protocol, witness count) or protocols with their requirements; `rampage language inspect` prints them all. A stripped binary's type metadata
  accessors and protocol witnesses are named as `swift-demangle --simplified` names them (`type metadata accessor
  for Foo`, `protocol witness for Hashable.hash(into:) in conformance Foo`); a witness of the image's own protocol,
  whose requirement names the binary does not keep, is named by position (`protocol witness #2 (getter) for
  ParsableCommand in conformance Math`). On the Swift corpus's stripped builds 97-99% of accessors and 99% of
  witnesses are named (dev `math`: 105 of 108 accessors, 716 of 720 witnesses), none wrong, and every own type and
  conformance is listed. `rampage-swift-demangle` gains a tree API (`demangle_type_into`, `demangle_symbol_into`,
  `print_node`) for resolvers ([plan](docs/plans/2026-12-05-swift-metadata.md)).

### Changes and fixes

- `language_metadata` fits its result cap on large images: the symbol, selector and Objective-C class lists are cut
  to fit, each with a `<list>_total` count and `truncated: true`, where a large Swift or Objective-C binary used to
  overflow the cap mid-JSON.

### Versions

- `ANALYSIS_VERSION` is 16 (functions found through `__CxxFrameHandler4` tables, Swift metadata names), so stored
  analyses are made afresh once; `DECOMPILE_CACHE_VERSION` is 8 and the decompiler worker protocol 20 (batch
  requests, class types).

## 1.21.0 (2026-12-03)

### Decompiled parameter types

- Decompiled parameters take pointer types from the function's own use of them: a parameter read or written
  through is a pointer, one accessed at a constant offset beyond its first byte (and never indexed) points to a
  structure synthesized from those accesses (`astruct_<entry>_<register>`, fields `field_0x<offset>`), and one only
  called is `code *`. Evidence only: analyst types, hints and prototypes win. On the parameter-type eval's held-out
  zlib and Lua builds, parameters in the right class rose from 28% to 63%. Decompiled C changes for most functions
  with pointer parameters (`DECOMPILE_CACHE_VERSION` 4, so stored decompilations are redone). `rampage-eval` and
  `types_headroom` `--path raw` turn the evidence off (`Project::set_parameter_evidence`) to reproduce the earlier
  numbers. See [type propagation](docs/type-propagation.md#parameter-types-from-a-functions-own-use).
- Decompiled parameters also take types from callees: each direct callee's parameters are locked as its own
  decompilation recovers them, with those types, so a parameter passed through takes the callee's type and a
  forwarding wrapper (tail calls too) keeps arguments it never reads. Stubs, variadic callees and callees with float
  parameters are left unlocked. On the held-out zlib and Lua builds, parameters in the right class rose to 76%,
  spurious parameters unchanged. A pointer read only by a 16-byte vector copy is `xunknown1 *`, no longer
  `xunknown1 (*) [16]`. `DECOMPILE_CACHE_VERSION` 5. See
  [type propagation](docs/type-propagation.md#parameter-types-from-callees).
- `identify_functions` with `apply` records the library function each applied name matched (annotation field
  `identity`), and the decompiler gives such a function the library's prototype while it keeps the name, so a
  stripped binary's `strlen` types its callers' arguments. Hand-given names still take no prototype. `rampage-eval`
  and `types_headroom` take `--path identified` to score after applying identification.

### Changes and fixes

- Agent benchmark: the closing instruction says an answer has no `"status"` field and shows `{"result":42}`, since
  agents copied the `{"status":"unknown",…}` fallback shape around right values. Strict scores before and after are
  not directly comparable.
- `evaluate_function` puts `result` first in its report when the function returned (field order only, CLI text
  output too), and the tool description names `result` as the value. Successful reports have never carried a
  `status` field: the `{"status":"ok","result":…}` answers in the Haiku v4 passes copy the
  `{"status":"unknown",…}` fallback shape in the benchmark prompt, not a tool result.
- `decompile` on a large function: `view=summary` and `view=code` no longer refuse when the evidence is over the
  60,000-byte budget. They keep the same number of leading rows in `variables`, `structure_metadata.variables` and
  `diagnostics.warnings`, with a `variables_omitted` (`warnings_omitted`) count beside each shortened list and a
  receipt in `view_projection.omissions`. A `view=code` result that does not fit and whose C is longer than one
  page (about 40,000 JSON bytes) refuses with the page count and the values to pass to the new `page` argument
  (0-based, `view=code` only), which returns whole lines with `code_page` (`page`, `pages`, `next_page`,
  `first_line`, `lines`, `total_lines`) and a `/code` receipt. CLI:
  `function decompile --view code --page N`. The Haiku v4 pass for 1.11.0 had six such refusals on Cortex-M0
  library functions. `view=full` still refuses when oversized.
- `enable_tools` with a guessed group name succeeds instead of failing: `firmware` (also `embedded`, `mcu`, `raw`)
  enables `types`, `formats` and `carve`, the groups that hold the firmware tools, and `classes`/`rtti` name `core`,
  which is always served; the earlier single-group names (`svd`, `signatures`, `apk`, …) work as before. The result
  gains `resolved`: each such name with the `groups` it enabled and a `reason`, and the `groups` schema enum lists
  the names. `RAMPAGE_MCP_TOOLS` takes the same names. A truly unknown name still fails with the list of groups.
  Agents in the Haiku v4 passes for 1.10.0, 1.11.0 and 1.20.0 asked for `firmware` and read the error as a failure.
- The demangler no longer reads a bare name that spells an Itanium type code as that type: a function named `f`,
  `i` or `v` keeps its name instead of showing as `float`, `int` or `void` (in `language_metadata`, function
  display names and everywhere else demangled names appear). Only names with a mangling prefix are demangled:
  Itanium `_Z` (`__Z` on Mach-O), block invokes (`___Z`, and `____Z` on Mach-O), global constructors and
  destructors (`_GLOBAL__I_`, `_GLOBAL__D_`), MSVC `?`, and Rust `_R` and legacy `_ZN…E`. Bare `ZN…E` and `RN…`
  names without the leading underscore are no longer read as Rust.

### Versions

- `DECOMPILE_CACHE_VERSION` is 5 (parameter types from dereferences and callees), so stored decompilations are made
  afresh once.

## 1.20.0 (2026-11-27)

### Firmware

- Raw projects: a code region the program writes is writable for the decompiler, so a Cortex-M application that runs
  from RAM no longer gets `Read-only address is written` on its global stores, and reads of its globals are no
  longer folded into the values the image holds; its function bodies, literal pools and strings stay read-only, so
  constants, calls, switch tables and string literals still fold (an initialised char array stays writable). A
  Cortex-M code region (primary, further `code` region or record run) is writable when mapped in SRAM (0x20000000 to
  0x3fffffff), and a decoded primary region when at least two functions store into it outside their bodies. The
  `raw` selector states it with `writable` (Cortex-M only; on the selector for the primary region, on a `regions`
  entry for a `code` region); `true` on `data` and `false` on `ram` are refused. `binary_info` reports `writable`
  and `writable_reason` on each region. Flash mappings, other profiles and native images decompile as before.
- `xrefs` and `search` `references` find loads and stores that reach a structure field through a base register plus
  an immediate offset (`ldr r1, =0x20001234` then `ldrb r0, [r1, #11]`, a MOVW/MOVT base, a Thumb `adds` on the
  base), with evidence on each row: `base` (the instruction that set the base, the base address, the offset and the
  access width) and `access` (`read` or `write`). On ARM and Thumb the base is followed across a function's
  branches and loops when every path into the access sets the same base; MIPS and RISC-V bases (a completed
  address pair or a GOT load) within a straight-line run. In a Raw Cortex-M project a field in unmapped RAM or
  peripheral space is listed too. The CLI's `function xrefs` prints the evidence. New fixture
  `tests/fixtures/firmware/raw-cortex-m-fields.bin`.
- Discovery resolves base-plus-offset field references into unmapped RAM and peripheral space for an ELF whose
  build attributes say M-profile, as it did for Raw Cortex-M projects.
- `peripheral_map` (MCP group `types`, Raw-capable; CLI `binary peripheral-map`) maps which code touches which
  memory-mapped peripheral without an SVD, from load and store instructions only (base-plus-offset field references
  and the constant-address access scan), so literal-pool words and tables never dereferenced stay out. Accesses in
  device space (Cortex-M peripheral, external device and private peripheral bus regions; MIPS32 kseg1; Xtensa ESP
  peripheral windows; any imported SVD peripheral) are grouped into blocks: the SVD peripheral, an architectural
  Cortex-M core block (SCB, NVIC, SysTick, MPU, DWT, ...) with register names, or the 1 KiB window of the base
  register's value. Counts first, then per block the offsets with read/write, width and functions, or with
  `by_function` per function the blocks and offsets it touches; filters by function and address range, paging, and
  a `next` naming the function writing the most registers. Misaligned accesses and "functions" that are data
  decoded as code are left out; Cortex-M bit-band alias stores count at the word and bit they reach. Raw and ELF
  Cortex-M images; a hosted binary gets an empty map with a note. `peripheral_access` now counts the same
  accesses. New fixture `tests/fixtures/firmware/raw-cortex-m-peripherals.bin`.
- Raw Cortex-M: a vector table the program fills in RAM the image has no bytes for (often reserved just below the
  copied code) and then installs through VTOR is read from the stores the reset-code follow saw, running on into
  mapped bytes after them, judged as the reset-time table is (an initial SP in RAM and an accepted Thumb Reset
  handler, or Reset and two more handlers in mapped code), and its handlers are seeded. `raw.scatter_load` reports
  `vector_table_bytes` (`mapped` or `stored`); a table nothing in the follow fills is still refused, and
  `vector_table_refused` names the mapped region that begins less than one table above it. New fixture
  `tests/fixtures/firmware/raw-cortex-m-scatter-vtor.bin`.
- Raw Cortex-M: when `vector_table` is refused (an image that starts with code), `binary_info` adds a `warnings` line
  and `list_functions` a `next` saying to reopen without `vector_table` and with `entry`, and what the refusal cost
  (no entry, so the reset code and its startup copies are not followed). Given `entry`, only the warning remains,
  saying to drop `vector_table`. The CLI's `function list` prints `next`.

### Object files and archives

- ELF relocatable objects (`.o`) load as IDA loads them: allocated sections are laid out from 0x10000, each aligned,
  undefined symbols get named slots in an `extern` segment (imports; functions where a call reaches them), common
  symbols a `COMMON` segment and GOT references a synthetic `.got`, and relocations are applied into a loaded copy
  for x86, x86-64, AArch64, ARM/Thumb (with `bl`/`blx` interworking), MIPS (HI16/LO16 pairing, `_gp_disp`, GOT16
  pages, CALL16) and RISC-V (PCREL HI20/LO12 pairs, CALL, ADD/SUB/SET), REL and RELA alike. Unapplied types are
  reported once per type. Functions, xrefs, strings, disassembly and decompiled C now work on objects: `xrefs` rows
  carry the `relocation` (type, symbol, addend) applied at the referencing instruction, `binary_info` reports the
  layout under `relocatable`, and the decompiler names externs, treats a jump to one (conditional or not) as a
  call followed by a return, binds GOT entries of local functions and folds an object's read-only data except
  fields whose relocation was left unapplied. Applied fields match `ld.lld`'s at the same layout on the fixtures.
  Before, an object listed no functions and could not be disassembled or decompiled.
- COFF objects (`.obj`: x64, x86, ARM64, Thumb-2, big objects too) and Mach-O `MH_OBJECT` objects (x86-64, arm64)
  load the same way. COFF: addends read from the field, `__imp_X` pointers as slots of a synthetic `.idata` import
  table holding the extern `X` (so calls through them decompile by name), weak externals resolved to their default,
  COMDAT, debug and directive sections handled (`binary_info` reports `comdats` and the `.drectve` `directives`),
  image base 0 for `ADDR32NB`, `.pdata` entries seeding function starts (SEH funclets); the format is `pe`. Mach-O:
  sections keep their own addresses moved by the base, `SUBTRACTOR` (a section-relative minuend too) and `ADDEND`
  pairs, a synthetic `__got`. COFF and Mach-O function symbols are sized to the next symbol in their section, so
  objects and libraries build signatures. Every relocation of the fixtures references the same symbol plus addend
  in rampage's image as in `lld-link`'s or `ld64.lld`'s output.
- Static libraries: a member of a GNU or BSD `ar` archive opens in any tool as `lib.a(member.o)` (`member.o#N`
  where names repeat), as the embedded image at its location, with its own annotations and cache entry;
  `binary_info` reports `archive_member`. Opening a whole library lists its members. `archive_inventory` (CLI
  `binary archive-inventory`) lists a library's members with the symbols its index gives each and the `open` path,
  and `contains` matches those symbols. See [object files](docs/object-files.md).
- MSVC `.lib` members open as `lib.lib(member.obj)`; import-library members (short import objects) are listed by
  `archive_inventory` with their `import` (DLL, symbol, kind, by name or ordinal) and refused with what they import
  when opened; a Mach-O universal `.a` lists every slice's members with their `arch` and a member path opens the
  slice `arch` picks.
- `build_signatures` (CLI `function build-signatures`) takes a static library as its path and builds from all its
  objects, adding PAT patterns whose wildcards are exactly the bytes relocations patched (the 16-bit immediate for
  MIPS `%hi`/`%lo`): a MIPS library's database names all seven of its functions in a program linked against it,
  where the objects' hashes alone named two; a COFF `.lib`'s names all ten functions of a program lld-link links
  from it. Members are skipped by format (import objects, alias-only objects), and the MCP call is cancellable.
- New fixtures in `tests/fixtures/objects` (`build-objects.sh`): ELF objects and `ar` libraries, COFF and Mach-O
  objects, `libobjects-coff.lib`, `imports-coff.lib`, `libobjects-macho.a`, `libobjects-mipsel.a` and
  `linked-mipsel`.

### CLI

- `binary decode --output PATH` writes the whole decoded output to a new file, through the same API function and with
  the same refusals as MCP `write_decoded_range`: a new file only (never over an existing file or symlink), mode
  0644, and the decode's size caps. The CLI resolves the directory typed (relative, through `..` or a symlinked
  `/tmp`) to its canonical path first; `--json` adds `written` (`path`, `bytes`) to the receipt and keeps `preview`.
- MCP tool names work at the CLI as hidden aliases where one CLI command does the same thing (`rampage binary_info
  FILE` runs `binary inspect`; also within a group). An unknown subcommand is refused with the command meant: the
  CLI route of an MCP tool name (with flags, as for `write_decoded_range`), a note that an MCP tool has no CLI
  command, or the nearest routes by edit distance (a prefix such as `function decomp` counts as close).
  `rampage help <tool>` shows the route's help. The mapping is one table, listed in the
  [CLI reference](docs/cli-reference.md#mcp-tool-names).

### Changes and fixes

- Decompiled C names a callee without a symbol `sub_<hex>` (lowercase hex byte address, as listings, `xrefs` and
  address arguments use it) instead of Ghidra's `func_0x<padded hex>`, also for calls into code discovery never made
  a function; the name resolves in every tool that takes an address, and the structured result's `calls[].name` and
  call tokens carry it for direct calls (before, `null` and empty). The decompiler's own default names (an
  undiscovered function decompiled by address, the targets in a virtual-call comment, which said `FUN_<hex>`) follow
  the same scheme.
- `write_decoded_range` and `endpoint_blocklist` refuse an output path that ends in a separator, and open the output
  directory one component at a time without following a symlink, so an ancestor swapped for a symlink after the
  check cannot redirect the write.

### Versions

- `ANALYSIS_VERSION` is 15 (field references, M-profile ELF discovery, archive members, and Mach-O objects, which
  were loaded unlaid-out before), so stored function discovery is made afresh once.
- `DECOMPILE_CACHE_VERSION` is 3 (`sub_<hex>` call names, object files), so stored decompilations are made afresh
  once.
- Worker protocol 17 (a jump to an extern decompiles as a call followed by a return).
- The Raw interpretation identity is `rampage-raw-interpretation-v7` (writable regions), so analyses cached for Raw
  projects are recomputed once.

## 1.11.0 (2026-11-22)

- `identify_functions` on Cortex-M firmware consults a new operand tier after the embedded set
  (`data/embedded-thumb-operands.json.gz`, 1.25 MB): the same training references hashed under scheme 4, which also
  masks Thumb load/store offsets and stack adjustments, so a library function whose structure offsets follow the
  kernel configuration or the compiler release is still named (source `rampage-builtin embedded operands`, a
  coarser match). The embedded call graph also trains on FreeRTOS kernels with every application hook on, so an
  enabled hook is no longer named after the library function that held its call position elsewhere. On the held-out GCC 14.3 fixtures recall rises from
  60.1% to 63.9% (Cortex-M4F) and from 45.4% to 46.3% (Cortex-M0), with no wrong or spurious name; on the new dev
  split (11 images from GCC 11.3, 12.2, 13.2 and 13.3) from 51.5% to 56.3%, with one false name fewer.
- `tools/embedded-signatures/build.py` builds a dev split (`dev`, from an owned program, kernel configuration and
  toolchains training does not use), tombstone negatives (`negatives`), a held-out negative gate (`negatives
  --gate`: other libraries, GCC 12.2, other levels) and the hooks kernels (`refs --config hooks`);
  `crates/rampage-eval/examples/embedded_operands.rs` builds the operand tier and runs its training (each GCC release
  left out), dev and negative gates.
- `identify_functions` runs call-graph propagation on Cortex-M firmware, from a new embedded call graph
  (`data/embedded-callgraph.json.gz`, 65 KB) built from the embedded set's training references. On the held-out
  GCC 14.3 fixtures recall rises from 51.3% to 60.1% (Cortex-M4F) and from 31.3% to 45.4% (Cortex-M0), with no
  wrong or spurious name; added names carry source `rampage-builtin call graph`. Link stubs and weak override
  points (application hooks, the HAL's weak defaults) are never propagated.
- `crates/rampage-eval/examples/embedded_call_graph.rs` rebuilds the embedded call graph reproducibly and refuses
  held-out builds. The flywheel engine chooses the call graph as production identification does.
- MCP: `path` and `raw` are optional. A call without them works on the one binary the connection has opened,
  with its selectors and its peripheral and annotation state; the result names it in `session_target`. With several
  open, the error lists them. An explicit `path` always wins and reuses the connection's Raw selector for it only
  when the file has no native header; `raw: null` asks for the native image.
- MCP: Intel HEX and S-record files open by path alone when their records start with a Cortex-M vector table whose
  initial stack pointer is in RAM; otherwise the error names the `raw` selector to pass. `disassemble` on a
  Cortex-M Raw project without an entry starts at the Reset handler and says so.
- MCP: an `evaluate_function` buffer whose `size` is short of its content takes the content's length (reporting
  `requested_size`); `inspect_data` reads at most 1024 bytes and uses the pointer width for other word sizes
  (reporting `truncated`, `requested_size`, `requested_word_size`); inspect_raw_code and inspect_sleigh limits and
  decoder timeouts clamp to their caps. `evaluate_function` takes `arguments` as `args`, and a list sent as JSON
  text.
- MCP: `enable_tools` says where the firmware tools live when asked for `firmware` and accepts unambiguous aliases
  (`svd`, `peripherals`, `yara`, `crypto`, `apk`, `dex`, `filesystem`, `signatures`). `import_svd` given the `.svd`
  as `path` uses the session's binary as the image, and its previews say nothing was applied. A Raw selector
  missing `base_address` gets the base a Cortex-M vector table suggests.

## 1.10.0 (2026-11-21)

- `integrity_checks` gives each check's stored and computed values, and each fix write's current and replacement
  values, as integers read at the field's width and byte order, beside the hex (a `0x` string above 2^53-1; none
  for digests).
- `raw`: `offset` defaults to 0 and `length` to the rest of the file; a range past the end names the range, the
  file's size and the longest length that fits; `format` accepts `bin`/`raw`; Cortex-M spellings such as
  `arm-thumb-cortex-m` select the profile, and ARMv8-M cores and architecture names get an explanatory error; a
  selector sent as a JSON string is parsed.
- Argument aliases: `xrefs` `target` (as `to`), `inspect_data` `count` (as `size`: bytes, or words of `word_size`
  bytes when that is given), `peripheral_access` `at` (as `peripheral`). Misplaced `svd` on `peripheral_access`,
  `class_name` on `class_evidence`, and `import_svd` with only a `.svd` path get errors naming the right call.
- Fix: `get_type` with a decompiler worker stopped at the native type library for any unknown name; DWARF and Go
  runtime metadata are now searched, so a Go type is found by its package-qualified name or full import path.
- ELF files without section headers (OpenWrt's `sstrip`) list their dynamic symbols, imports, exports and import
  slots, read through `PT_DYNAMIC`, on every architecture. `DT_INIT`, `DT_FINI` and the init and fini arrays seed
  function discovery.
- MIPS16e code in 32-bit MIPS ELF files is decoded: `disassemble`, `list_functions`, `xrefs`, `decompile` and
  `evaluate_function` work on it, including calls across `jalx` and through GOT entries. Most OpenWrt programs,
  `busybox` among them, are MIPS16e. microMIPS and 64-bit MIPS16e are still reported as not decoded.
- MIPS: musl's dynamic `_start_c` and MIPS16e function-pointer tables seed discovery; addresses of strings in the
  executable segment no longer start functions.
- `ANALYSIS_VERSION` 10; worker protocol 16.

## 1.9.0 (2026-11-21)

- Acceptance pass on public firmware (OpenWrt MIPS images, MicroPython ESP32/ESP8266, Debian mipsel zlib, an
  F-Droid APK pair): report in `docs/benchmarks/acceptance-2026-11-20.md`. Fixes from it below.
- `check_claim`: a checksum claim without `args` also tries the `(seed, data, length)` and `(data, length, seed)`
  layouts (zlib's `crc32` was refuted). It is refuted only when every layout gives a counterexample or crashes as
  a wrong layout does; a layout stopped by a limit or by data set at run time keeps the claim unknown, with what
  would decide it.
- Decompiler: MIPS calls through a global GOT entry render by the name of the function its dynamic symbol
  defines, when the entry holds that symbol's value.
- MIPS: an ELF whose header marks MIPS16e or microMIPS gets a `binary_info` warning and a `list_functions` note
  that it is not decoded. `jalx` targets, and symbols, exports or entries at addresses that are not 4-byte
  aligned, start no function.
- ESP: flash dumps that start at flash 0x1000 are read correctly by `diff_firmware`, `file_layout` and the open
  guidance, when the dump starts with an ESP32 or ESP32-S2 bootloader or, if that fails its digest, when the
  partition table at file 0x7000 points at application images 0x1000 bytes early.
- `carve`: OpenWrt's UBI end-of-image marker is accepted and noted; uImage notes give load address, entry, data
  size and compression by name.
- `diff_firmware`: a page cut to fit the result continues after its last row (it skipped rows).
- MCP: a `diff_builds` open error points at `diff_firmware`.
- Persistent analysis store (experimental): also keeps each decompiled function. The key covers the binary's
  analysis key, the function, the decompiler options, where decompilation runs (in process, or the worker with its
  limits and executable), `DECOMPILE_CACHE_VERSION`, and every annotation except comments and findings. A comment
  keeps every stored decompilation; any other edit makes them miss until each is decompiled again; undo returns to
  the earlier results. A repeated decompilation takes 27–170 ms instead of 0.5–6.4 s, and `find_main` drops from
  8.4 s to 67 ms on a 26 MB Go binary. Rows are checksummed (not authenticated), framed with their own key and
  decoded strictly; anything else decompiles afresh. Nothing is read or written when `GHIDRA_INSTALL_DIR` is set or
  the binary's file changed in place since it was opened. `binary_info`'s `analysis_store` reports
  `decompilations` (hits, stored, rejected, last_rejection). One size bound covers discovery and decompilations,
  kept as a running total with indexed eviction of the least recently used entries. The store file moves to
  `rampage-analysis-store-v2.sqlite`; the v1 file in the default directory is removed.
- Analysis store: Raw projects reopened automatically with carried record seeds (common for decoded Cortex-M
  update images) are now stored, with the seeds in the key, instead of being `unsupported`. On a 3.5 MB decoded
  Cortex-M image a repeated decompilation drops from 1.2 s to 0.12 s, across processes too.
- `rampage server store [--clear]` (experimental): shows the store file, its size and bound, and entries per kind;
  `--clear` deletes it after checking that it is a rampage store.
- Fix: decompiling a large Raw Cortex-M image through the worker failed with "JSON wire depth/node limit exceeded"
  (a 3.7 MB image has 413,000 code-mode points). Worker protocol 15 packs the points into one string, unchanged;
  such images now decompile through the worker as in process (1.5 s, 27 ms from the store).
- Fix: once an image had been through patch authority (`patch_bytes`, `integrity_checks`), every edit, a comment
  included, rediscovered every function, because the effective views MCP tools read were never stored (15–19 s per
  call on a 3.7 MB Raw Cortex-M image). Views are now stored, keyed by their own bytes, so later views reuse the
  analysis.
- Faster: validating an effective view with no active patch no longer copies and re-loads the image. Every tool
  call after patch authority drops from 450 to 150 ms on a 26 MB static ELF, and from 140 to 46 ms on 7.9 MB.

- `check_claim` (MCP core, experimental): check structured claims about a binary before reporting them. Each
  claim is answered verified, refuted (with a counterexample) or unknown (with what would decide it), with
  evidence, method and confidence (exact, sampled, static, heuristic). Kinds: `returns` (one call's result, via
  evaluate_function); `computes` (a parameterised CRC, checksum, hash, digest, SHA-256 block or byte transform, or
  an integer expression with per-argument widths, on seeded generated inputs with edge cases and optional setup
  calls); `calls` (through stubs, through callees to a depth, and call order on the CFG); `references` (xrefs,
  through pointers in data); `constant` (an immediate, loaded literal or read-only load in a function's code; its
  absence is never refuted); `region` (a stored checksum recomputed, or a valid check integrity_checks found);
  `lock` (lock_mechanisms); `layout` (type library, DWARF and Go metadata). A mismatch after reading data the
  program sets at run time is unknown, never refuted, and a refutation that relied on initialised writable data
  says so. Batches of 32, budgeted. The server instructions ask agents to check claims before reporting them. See
  docs/claim-checking.md.
- `diff_firmware` (MCP `carve` group, experimental): compares two versions of a device update in one call. Each side
  is taken apart into components (an executable, a Cortex-M flash image, an LZSS/LZ4-block update container's
  decoded streams, ESP flash partitions and app images, a filesystem image, APK or directory, images `carve`
  validates) and components are paired across versions (files by path, partitions by label, streams by order and
  size; each pair says how in `paired_by`). Reports container facts that differ, files added, removed and changed
  (SHA-256) with changed programs taken apart in turn, Android manifest facts, and per changed code image the
  functions changed, added and removed (the `transfer_annotations` matcher, completed by multiset pairing of
  identical and address-normalised bodies, with literal-pool constants compared by value, so moved code is not
  reported and a changed constant is), strings, version identifiers, endpoints, lock mechanisms, integrity checks
  and capture sources added or removed. `component` pages one part or diffs one function instruction by
  instruction; a soft deadline, images analysed, scratch files and bytes read are budgeted and what is left out is
  listed. See docs/firmware-diffing.md.
- `integrity_checks` preview (no `fix`): a check whose stored value cannot be patched (it lies in decoded Raw bytes)
  is now listed in `notes` and left out of the planned writes, instead of failing the whole report. With `fix` it
  still fails.
- `transfer_annotations`: a data reference from a block before its function's entry no longer panics.
- Xtensa (experimental): a native decoder for ESP32 (windowed ABI) and ESP8266 (call0) code. Xtensa ELF files load
  (`.xtensa.info`, or a prologue vote, picks the ABI); `l32r` literals give string, data and call references and
  -mlongcalls' `l32r` + `callx` resolves; discovery seeds `entry` and frame-allocating prologues and resolves switch
  tables; `decompile` uses Ghidra's Xtensa model with literals folded in firmware (call0 code with `__call0`, worker
  protocol 14); `evaluate_function` runs both ABIs with register windows and zero-overhead loops (convention
  `xtensa`); `find_main` takes `app_main` from ESP-IDF's `main_task`; constant search and `integrity_checks` read
  `l32r` constants. The Raw Xtensa profile is natively decoded (4 MiB, further regions, decompile).
- ESP app images and flash dumps: Raw `format: "esp"` maps an app image (magic 0xE9) by its segment headers, with
  aliases `esp32`/`esp8266`; `binary_info` reports `raw.esp` (chip, ABI, segments, checksum and SHA-256 checks,
  `esp_app_desc`). `binary_info`, `file_layout`, `carve` (`esp_image`, `esp_partition_table`) and `list_dir`
  (`esp_image`, `esp_flash`) name a flash dump's bootloader, partition table and each app's selector; partition
  tables count only with a matching MD5 entry or fully plausible entries, and image checks share a scan budget.
- Xtensa firmware lists NUL-terminated strings in executable flash; Xtensa `disassemble` comments each `l32r` with
  what it loads.
- MIPS position-independent Linux userland (routers, cameras): `$gp` is followed from `$t9` at each function entry
  or from GCC's restores after calls, so GOT loads give string and data references and calls through the GOT name
  their imports; GNU ld's lazy-binding `.MIPS.stubs` are named `<import>@plt`; the GOT and global pointer are read
  from the dynamic section, so binaries without section headers keep them; the decompiler gets `$t9` and `$gp` at
  each function's entry, so calls read `getenv("...")` instead of `in_t9` offsets.
- `find_main` on MIPS: `__libc_start_main`'s first argument in `$a0` (from the GOT or a delay slot) and musl's
  `_start` to `_start_c`.
- Raw MIPS32 profiles (`mips`, `mipsel`; experimental) for boot ROMs and bare-metal images: natively decoded up to
  4 MiB with further regions, `decompile` and `evaluate_function` work, the entry defaults to `base_address` (the
  reset vector), and `find_main` follows `b reset` over the exception vectors to the jump made after `$sp` is set.
- MIPS typed operands: constant search matches MIPS immediates and `lui`/`ori` constants (`loaded_constant`), and
  `integrity_checks` names MIPS CRC routines by a `lui`/`ori` polynomial or a CRC-16 immediate in a shift-and-XOR
  loop.
- `evaluate_function` runs code in the code sections of an ELF PIE or shared object linked at 0; address 0 and the
  headers still fault.
- Raw string listing keeps strings whose `\r\n` comes before the NUL.
- Decompiler worker protocol 13 (`entry_registers`); `ANALYSIS_VERSION` 9 (MIPS analysis results differ).
- `evaluate_function` interprets the SSE, SSSE3, SSE4.1/4.2 and AVX/AVX2 operations Sleigh leaves as processor
  operations (shuffles, packs, blends, extensions, saturating and high multiplies, AVX shifts and permutes, packed
  float arithmetic, comparisons, rounding, conversions, `crc32`) and 32-bit ARM `vcvt` with its rounding modes;
  instructions with long p-code (AVX per-byte compares) decode.
- `evaluate_function` takes float arguments (`{float, bits}`) and reads float results (`return_float` 32/64) under
  each ABI: XMM registers on x86-64, the stack and ST0 on 32-bit x86 (fastcall floats on the stack), s/d registers
  on AArch64 and ARM hard float (`aapcs_vfp`, detected from the ELF header), core registers under ARM soft float.
  Float p-code follows IEEE rounding (to nearest even); x87 80-bit values convert exactly.
- `evaluate_function` `trace: N` returns the first and last N executed instructions with the registers and memory
  each wrote.
- New library models: `sprintf`/`snprintf` (and `__chk` forms, with 64-bit arguments in even register pairs and
  Apple arm64 variadics on the stack), `strdup`/`strndup`, C++ `operator new`/`delete` (placement and aligned forms
  are not modelled).
- `decompile` points small value-returning functions at `evaluate_function`; the server instructions and the tool
  description say to run functions rather than trace them by hand.
- Fix: `evaluate_function` refused every float conversion (`INT2FLOAT`, `TRUNC`, ...) because of an opcode-name
  mismatch.
- Fix: argument buffers read to the end of their page, so aligned SSE string loops no longer stop at the buffer's
  end.

## 1.8.0 (2026-11-19)

- `search` on 32-bit ARM/Thumb matches constants loaded from literal pools or built by MOVW/MOVT
  (`loaded_constant`); results stay lower bounds. The work charges for the decoder's mode map, get-PC lookahead and
  sorted-list lookups were overstated: a 3.5 MB Thumb image now scans all discovered code in about an eighth of the
  budget, where it used to stop a tenth of the way in.
- Raw Cortex-M: code that calls an inferred CRC routine with a Thumb `bl` is seeded with it (three rounds of
  callers), so `xrefs` to the routine finds the check. `ANALYSIS_VERSION` 8.
- `xrefs` `to` with no result explains itself in `notes`: the string start the address lies inside, `bl` sites in
  undiscovered Thumb code, and that calls through pointers are not resolved.
- `lock_mechanisms` reports `coverage.functions_discovered` and says when it analysed under a tenth of them.
- ARM code addresses with the Thumb bit set work in `decompile` (including `exact_entry`), `disassemble`,
  `function_graph`, `function_summary`, `xrefs from` and Cortex-M `evaluate_function`, each with a note; bit 0 is
  cleared only where the code is known to be Thumb.
- `triage` and `triage_report` answer a file with no executable header at container level (layout, compressed
  components, carve candidates, ready-to-run next calls) instead of erroring.
- A RAM vector table installed through VTOR and filled at run time is reported as such.
- File tools that only read (`list_dir`, `carve`, `fs_list`, `file_layout`, `dex_metadata` and others) carry the
  MCP read-only annotation; `query_debugger` is read-only and open-world.
- Committed fixtures no longer carry local paths. Zig fixture builds blank the start-file and cache directories zig
  writes into debug info, Go fixtures build with `-trimpath`, and CI fails on any tracked file naming a home or
  temp directory. Fixed a flaky debugger UI test.
- `carve` recognises UBI and UBIFS images, JFFS2 and CramFS file systems, TRX containers, device trees (and FIT
  images), LZ4 frames, lzop files, MBR and GPT disks (at 512-byte-aligned offsets), FAT12/16/32 volumes, and UEFI
  firmware volumes and capsules, each checked by its CRC or checksum with header checks ported from binwalk.
  Inside UBIFS, JFFS2 and CramFS images only validated executables are reported; inside UBI volumes every validated
  candidate; inside TRX, device tree, MBR/GPT, FAT and UEFI containers, which `fs_list` does not read, every
  candidate, marked with its container. Device tree, UEFI volume, LZ4 and boot-sector magics report nothing unless
  the whole header checks out, so ordinary binaries stay quiet. Every walk and checksum has its own budget, and past
  65,536 candidates left out inside images the rest of the image is skipped and noted. A faster prefilter makes
  the scan of large files about 20% quicker.
- `fs_list` and `fs_extract` read UBI and UBIFS. UBI images (raw flash dumps or `ubinize` output) list their
  volumes as `<name>.img`, rebuilt from their eraseblocks with duplicate copies resolved by sequence number and data
  CRC; each volume opens through `inner` (UBIFS, SquashFS or any other format read here). UBIFS, inside a volume or
  as a bare dump, is read through its index and the journal written since the last commit; data may be
  uncompressed, LZO, zlib or zstd, and symlinks, hard links and device nodes are listed. Extended attributes and
  fscrypt-encrypted content are not read.
- `carve` recognises the images `fs_list` reads: ext2/3/4 (extent from the superblock), Android sparse images
  (extent from the chunk headers), OTA payloads (extent from the manifest's operations and signature), tar (extent
  from walking the headers) and bzip2 streams. Inside a SquashFS, Android sparse or OTA payload image whose
  validated extent fits the file, only executables whose headers validate are reported; inside such an ext, tar,
  cpio or ZIP image, every candidate whose header validates, each marked with the image it is in. The image's notes
  count what was left out, so a firmware composite no longer lists hundreds of xz and zstd blocks from inside its
  SquashFS images (245 candidates down to 24 on the fixture composite). An image only encloses others when its
  structure checks out: SquashFS table offsets in order within bytes_used, OTA manifests with operations, sparse
  chunks that cover the declared blocks. A SquashFS image that records no compressor (id 0, as backhand writes it)
  is now recognised. An ELF whose section header table is not its own (a file fragmented inside an ext image) keeps
  its program-header extent instead of reporting one past 8 GiB. Tar, sparse and OTA header walks each have a
  64 MiB budget, so repeated headers stay fast. The ext, tar, bzip2 and sparse checks are adapted from binwalk
  (MIT; see THIRD-PARTY-NOTICES).

- A Cortex-M Raw `binary_info` names where to start reading: `raw.starting_points` lists at most eight functions,
  each with its reasons (the reset handler, the function scatter-load's jump lands in and a trampoline's target,
  `find_main`'s candidate, the largest routines of the init table the startup walks, inferred CRC routines), and
  the summary view keeps the whole list. The list is computed once per project, and following the startup code
  judges each function once within an instruction budget (a fan of calls three levels deep was cubic). Before
  discovery has run, `binary_info`'s `next` says how to run it.

- A Cortex-M Raw project's reset-time vector table is refused as a whole when Reset is no Thumb handler in the
  code, or when its initial SP lies outside RAM (0x10000000 to 0x40000000, or a mapped `ram` region) and fewer than
  two other handlers check out: `raw.vector_table.refused_reason` says why and to open the image with `entry`
  instead, and nothing of it is seeded (fifth Haiku run: code at offset 0 was reported as an initial SP). A table
  whose Reset and handlers check out keeps working with an SP in external SDRAM or a part's own RAM, the SP word
  flagged `sp_outside_ram`.

- CRC routines `integrity_checks` infers on a Cortex-M Raw project (a polynomial literal loaded outside every
  discovered function, after a `push {..., lr}` prologue) are seeded into discovery when the session opens the
  project with `pointer_tables` unset, so `decompile`, `lock_mechanisms` and `integrity_checks` see them as
  functions; `binary_info` lists them in `raw.inferred_seeds` with the evidence, at most 16, and the project is
  cached under both interpretations. A polynomial inside a CRC table is no literal, and the routine must decode
  cleanly to its return; a refused reopen is reported in `raw.inferred_seeds_refused`.

- `decompile` with `exact_entry` takes Raw Cortex-M Thumb code: the plan has no imports to verify, the decompiler
  gets the discovered Thumb mode points and the same flash-constant folding and volatile device ranges as plain
  `decompile`, and an odd (Thumb-bit) address is refused. Other ARM code is still refused, and the refusal now
  points at plain `decompile`, which takes any code address.

- `find_main` takes a Raw project. On Cortex-M it follows the reset handler, through scatter-load's jump into copied
  code and a trampoline that loads the next code address, to the first call that never returns (an infinite loop,
  `svc`, PendSV pended through ICSR); after the C runtime init (copies, zero fills, an init-table walk) that callee
  is the candidate at medium confidence, and copied code that itself calls the scheduler start is main. Every
  candidate lists its instructions; a reset handler with no runtime init gets none.

- Raw Cortex-M discovery reaches code named only in data, so `xrefs` finds the code that loads a string (fifth
  Haiku run: the updater's sum-error strings had no references). After discovery, the words after each address the
  code references are read, and odd words pointing at a function become seeds, for up to three more rounds: RTOS
  thread definitions, descriptors and init tables passed by address. A target must open with `push {..., lr}`, or
  (outside an array, so case-label tables do not count) follow a function end, and decode straight to a return or
  branch. Each record and target is judged once across rounds, one budget bounds all their work, and
  `raw.record_seeds` reports seeds, rounds, work and whether it was truncated. The pointer-table scan covers every
  code region (an init-hook array in code copied to TCM) within its own decode budget (`walk_budget_exhausted`),
  and the automatic scan also runs when discovered functions cover less than an eighth of the code-like bytes
  (runs of one repeated byte excluded; `raw.pointer_tables.automatic.covered_bytes`). The pointer-table scan and
  inferred CRC seeds share one reopen, which carries the record seeds over instead of finding them again. In
  M-profile Thumb code, `adr rN, #0` (a string placed right after it) is a data reference. On the run's updater,
  discovery goes from 37 to 991 functions and each sum-error string has its referencing function.

- Hints: `list_dir`'s `next` names `fs_list` for ZIP archives and `dex_metadata` for APK, AAB, JAR and DEX files,
  and opening a bare DEX file as a binary points at `dex_metadata` instead of the headerless-image selectors.

## 1.7.0 (2026-11-17)

- Shorter tool descriptions: an agent session's default `tools/list` is 26% smaller (134,699 to 99,455 bytes, about
  8,800 fewer tokens; 24% smaller with every group), and the server instructions leave 358 characters spare before
  Claude Code's cut. Descriptions keep when to use each tool, required arguments, side effects and key outputs; the
  caveats and limits they dropped are in the [MCP reference](docs/mcp.md#tool-details). `inspect_data` no longer
  lists the full Raw request schema beside its compact `raw` selector. Field names, types and required arguments are
  unchanged; description text is outside the stable surface (docs/stability.md). A new test fails if the default
  list grows past its budget.
- Android APKs and DEX files: the new `android` group's `dex_metadata` reads an APK, AAB, JAR or DEX file (or a
  directory of them): package, versions and SDK levels, permissions with their platform protection level and a
  privacy category, components with intent filters, exported state and start-at-boot receivers, native libraries
  per ABI with their `Java_*` JNI exports, DEX 035–041 files with checksum and signature checks, and pages of
  classes, methods, components, permissions, native libraries or DEX files; the summary stays within its byte
  budget with `*_total` counts. The DEX, binary XML and manifest readers are in-house (new crate
  `rampage-dex`) and capped against hostile input. `dex_code` lists one method's Dalvik bytecode, smali style:
  all 256 opcodes and the switch and array payloads, with strings, types, fields, methods, protos, call sites and
  method handles resolved, try ranges with catch types, paged by instruction or from a code address.
  `dex_metadata`'s `privacy` section lists the Android capture and personal-data APIs the DEX code invokes
  (`AudioRecord`, `MediaRecorder`, camera and camera2, `MediaProjection`, `SpeechRecognizer`, location,
  device identifiers) with their callers, whether the manifest requests the guarding permission, and the
  start-at-boot receivers that reach them, plus `AccessibilityService` subclasses. Its `jni` section links each
  declared `native` method to the `Java_` export that binds it (short or long mangled name), names the libraries
  with `JNI_OnLoad` that likely register it by table, and lists exports no native method claims. See
  [Android APKs and DEX](docs/android.md).
- `privacy_surface` reads APKs and DEX files: capture sources are the Android capture APIs each method invokes,
  sinks the network calls (`URL`, `HttpURLConnection`, sockets, OkHttp, Volley, Retrofit, `WebView`, Paho MQTT,
  gRPC, Cronet) and file writes, with the endpoints the method or its direct callers load. Paths follow a call
  graph across every DEX file: direct invokes, virtual and interface invokes resolved through the app's class
  hierarchy (overrides found by name are marked `by_name` and rank lower), callbacks and `const-class` component
  starts. Triggers name boot receivers (and the services they start), the Application class, push messages,
  scheduled work, exported components, UI callbacks and activities; `no_user_trigger` is withheld when the walk is
  cut, a caller is linked by name, reflection is on the way or the app loads code at run time. Each JNI library's
  own report is merged, labelled with its origin, and a Java caller of a `native` method reaches what the bound
  `Java_` export reaches. See [privacy surface](docs/privacy-surface.md#apks-and-dex-files).
- `privacy_surface` on a directory, such as an extracted firmware tree: one page of programs and APKs that may
  capture (`cursor`, `max_files`, `timeout_ms`), merged and labelled by file, plus the tree's Android init `.rc`
  services, systemd units, init.d scripts and inittab, so a capture in a program init starts at boot is tied to
  the init file and line (`no_user_trigger: <program> is started at boot, ...`) and a `Boot services` section
  lists every start read. See [directories](docs/privacy-surface.md#directories-extracted-trees).
- String decryption for DEX code: call sites where constants go into a static app method returning `String` are
  emulated by a bounded Dalvik interpreter (arithmetic, arrays, `String`/`StringBuilder`, chars, Base64, the
  decoder class's statics; no I/O or reflection; any unmodelled instruction or call, and the step, depth,
  allocation and string-length budgets, stop it). `dex_metadata` pages the results with `list:
  "decoded_strings"` (decoder, call site, inputs), `endpoint_inventory` with `decode` reports them as
  `dex_decoded` evidence, and `privacy_surface` names them as sink endpoints and lists them in a `Decoded strings`
  section. See
  [decoded strings](docs/android.md#decoded-strings).
- `dex_code` `view: "pseudo"`: structured pseudocode of one method, paged by line: parameters named `this`, `p1`,
  ..., locals declared with the type their writes give them, `while (true)` loops with `break`/`continue` and
  `if`/`else` read from the control flow, Java-like calls with results and constructors folded, const-strings
  inline, and `goto` labels for jumps that fit no structure. Not Java decompilation; bounded by instructions,
  nesting and lines. See [pseudocode](docs/android.md#pseudocode).
- Rust API: `WorkflowReport::target` is now an `Option<ReportTarget>` (a report on an APK, DEX file or directory has
  an `input` instead); the JSON of binary reports is unchanged.
- `dex_metadata`'s `accessibility_services` follows the class hierarchy across every DEX file of an APK.
- `endpoint_inventory` reads APKs and DEX files: each DEX string pool with the methods that load every string and
  the networking calls they make (`dex_string` evidence), and each native library in the APK. See
  [endpoint inventory](docs/endpoint-inventory.md).
- ZIP archives in `fs_list` and `fs_extract`: stored and deflated members (ZIP64 included) with the central
  directory as the authority, inflation stopped at the declared size, the per-file limit and the ratio meter, so
  an APK's native libraries can be extracted and opened by path. See [firmware images](docs/firmware-images.md).

## 1.6.0 (2026-11-16)

- `integrity_checks` on Raw firmware: on Cortex-M, a CRC polynomial literal that no discovered code references is
  followed to the `ldr` that loads it, and the routine around it is listed with `inferred_range`. On a Raw project
  over a container file, `container_streams` lists each compressed stream a record describes, with the record's
  byte sum or CRC-32 as a check over the stream (or a note that it does not verify), and `next` gives the decoded
  image's `raw` selector. The search is bounded (64 candidates, 64 MiB of CRC-32, 8 decodes within 6 s). See [MCP](docs/mcp.md).
- More tools on Raw projects: `function_summary`, `find_crypto`, `triage` and `triage_report` take the `raw`
  selector and read the mapped regions, decoded ones included, at mapped addresses; on Raw input `triage` and
  `triage_report` say which file-format facts do not apply. See [MCP](docs/mcp.md#raw-projects).
- Raw `binary_info` fits the tool budget: on a Raw project the summary view keeps the first 3 rows of every list
  under `raw` (decode receipts, vector and pointer tables, scatter-load copies, base evidence) with counts and
  omission receipts, a full view too large for 60,000 bytes keeps 16, and sections that still do not fit are
  reduced to their scalar fields and counts, so the call no longer fails over size. Native results are unchanged.
- Sparse Raw discovery runs the pointer-table scan itself: a Cortex-M `raw` selector that leaves `pointer_tables`
  unset now scans for tables of code pointers when discovery from the entry, seeds, vector table and scatter-load
  jump finds fewer than one function per 16 KiB of code, instead of only suggesting it. `binary_info` reports why
  and the `outcome` (`applied`, `found_none` or `refused`) under `raw.pointer_tables.automatic` and
  `list_functions` adds a `note`; `true` and `false` keep their meaning, an explicit request for the resulting
  interpretation shares the project, and discovery in proportion leaves the project unchanged. See [MCP](docs/mcp.md#raw-projects).
- Privacy surface: the new `privacy_surface` report (group `carve`) maps what one binary can capture and where it
  can send it. Sources are microphone, camera, screen and input-device capture: ALSA, tinyalsa, PulseAudio,
  PortAudio and AAudio input, V4L2, framebuffer, DRM and evdev ioctls (matched by type and number at any ABI size),
  libevdev/libinput, X11 screen reads, NDK camera2, Android native `AudioRecord`/`MediaRecorder`/`Camera`/screenshot
  classes in mangled names, and device-path and Android class-name strings. A constant argument read just before
  the call (capture stream, `PCM_IN`, `PA_STREAM_RECORD`, an ioctl request code) raises a source's evidence from
  `name` to `argument`, and a playback-direction call is listed as excluded instead; evidence also used without
  capturing (device nodes, framebuffer and codec-capable requests, unread directions) is marked ambiguous and ranks
  lower. Sinks are TLS, libcurl, WinINet/WinHTTP, MQTT and WebSocket sends, socket sends (network or local IPC, told
  apart when the socket's domain is a constant), with the endpoints the function or its direct callers name, and file
  writes (`fopen` with a writing mode, `open` with write flags; device paths excluded) as weaker sinks. Paths between
  capture and send are ranked (same function, direct call, a few calls down, a shared caller) with their call chains
  and a shared writable global as a data-link hint. Triggers follow callers, callbacks, thread starts and signal
  handlers up to six levels: program start (entry, `main`, `.init_array`, `JNI_OnLoad`), timers and sleeping loops,
  network commands and user input (also a sibling call that reads input); `no_user_trigger` says a capture with
  direction-specific evidence is reached from program start with no input or UI handling found among its callers,
  and is withheld when a caller is referenced from a data table or the walk was cut. Evidence, never intent. See [privacy surface](docs/privacy-surface.md).
- Load-address inference for Raw Cortex-M code: `decode_file_range` and `probe_compression` return
  `base_candidates` for decoded bytes (at most five bases with evidence: pointer words landing on `push {..., lr}`
  prologues and string starts, literal-pool and `movw`/`movt` constants, reset-code constants, a vector table at
  offset 0 and container-record hints), and `next` names the base when one is clearly strongest. Both also return
  `container_record` when words just before the stream hold its compressed length and decoded size: each word's
  inferred role (byte sum or CRC-32 of the compressed bytes, payload offset, address) and `base_hints`. A Cortex-M
  Raw `binary_info` reports `raw.base_check`, whether `base_address` fits the image, and names the better base in
  `next` when it does not, including when the reset-code follow fetched outside every region at an address another
  candidate maps. Bounded (about 65 ms for 3.5 MiB) and memoized. See
  [MCP](docs/mcp.md#load-address-candidates-and-base_check).
- Compressed images as Raw code: the `raw` selector takes `decode` (a region's decoder parameters) on the primary
  region, so a compressed application maps its decoded bytes as the code region; `vector_table`, `pointer_tables`
  and seeds read them, `length` counts encoded bytes (at most 8 MiB) and the decoded size obeys the profile's cap.
  `binary_info` reports the decode receipt as the region's source. See
  [MCP](docs/mcp.md#a-compressed-image-as-the-code-region).
- Decoders name the next step: `decode_file_range` and each reproduced `probe_compression` candidate return
  `open_as_raw`, a `raw` selector for the decoded bytes (offset, length and `decode`), with a one-line `next`
  saying to add a profile and load address and pass it to a Raw-capable tool.
- Decoded bytes to a file: the new `write_decoded_range` file tool (group `carve`) decodes a range as
  `decode_file_range` does and writes the whole output to a new file at an absolute `output_path`. It never
  replaces a file, never writes through a symlinked directory or target, creates the file exclusively with mode
  0644, and reports `written`. `decode_file_range` itself writes nothing. See [decoding](docs/decoding.md#mcp).
- Folders: the new `list_dir` file tool (group `core`) lists a directory, each entry with its kind (symlinks shown,
  never followed), size and a format sniffed from its first bytes (executables, filesystem images, archives and
  compressed streams, Intel HEX, S-records, text), sorted by name and paged by cursor in memory bounded by the page
  (a directory past 1,000,000 entries is listed in part, saying so), so an agent given only a folder can start. `endpoint_inventory` names the first 20 files it ignored, with the reason, in
  `ignored_entries`. See [MCP](docs/mcp.md).
- Raw projects: `list_strings` and `inspect_data` take the `raw` selector. Strings come from every backed region
  at mapped addresses, decoded regions included; in a code region a run is listed when a NUL ends it and no
  discovered instruction overlaps it, since flash images keep constants among their code. `inspect_data` gives a
  file offset only for bytes mapped from a file range. See [MCP](docs/mcp.md#raw-projects).
- Raw regions copied from another region: a Cortex-M `regions` entry takes `from: {region, offset}` instead of a
  file range, mapping `length` bytes of the primary region (decoded bytes included) or an earlier region at its own
  base, as startup code copies code and initialised data to their run addresses. Copies count against the 4 MiB
  cap, `binary_info` reports the source as `slice` (`region`, `offset`, `length`) with the region's SHA-256, and
  patches go to the source region. The interpretation identity is now `rampage-raw-interpretation-v6`. See
  [MCP](docs/mcp.md#multiple-regions-intel-hex-and-s-records).
- Scatter-load copies: a Cortex-M Raw project follows its reset code from the entry with a bounded, deterministic
  Thumb interpreter (no host effects, 2,000,000 instructions at most) and records what startup code copies to run
  addresses and zeroes: GCC-style loops over linker symbols, Arm-style region tables walked with copy and zero
  handlers, and routines called with constant triples alike. `binary_info` reports `raw.scatter_load` (why the
  follow stopped, the jump into copied code, and each copy's kind, destination, length, source, store sites and
  calling routine); by default a copy from mapped bytes to an unmapped destination is mapped there (code when the
  copied code ran and nothing stored into it, RAM otherwise, zero fills as unbacked RAM) unless a skipped call or
  an unclean stop cut it off mid-routine, and the jump into the copied code is seeded, so discovery and
  decompilation reach code that runs from TCM or RAM. `"scatter_load": false` reports without
  mapping. Calls the follow cannot complete are skipped and listed. A patch inside a mapped copy is refused with
  the load address to patch instead. See [MCP](docs/mcp.md#scatter-load-copies).
- Relocated vector tables: after the jump into copied code the reset-code follow goes on (at most 200,000
  instructions) and reports constant stores to VTOR in `raw.scatter_load` (the first eight in `vtor_stores`, the
  last in `last_vtor_store`); the table at the last value is read when a mapped region holds it and its accepted
  handlers are seeded, or `vector_table_refused` says why. A copy the code then stores into is marked
  `written_after_jump` and maps as RAM, not code.
- Thumb disassembly: a 16-bit `add`/`sub Rdn, #imm8` inside an IT block printed its immediate four times too large
  (`subhs r1, #40` as `#160`); only the SP-relative, literal and `adr` forms count words.
- Raw discovery that stops early says so: when a Raw project's discovery finds fewer than one function per 16 KiB
  of code, `list_functions` (and `binary_info` once discovery has run) return a one-line `next` naming
  `"pointer_tables": true` (Cortex-M, when off) and mapping the startup copies (when `"scatter_load": false` left
  them unmapped). See [MCP](docs/mcp.md#scatter-load-copies).

## 1.5.0 (2026-11-15)

- Endpoint inventory and blocklists: the new `endpoint_inventory` and `endpoint_blocklist` file tools (group
  `carve`). `endpoint_inventory` lists the network endpoints of one binary or of a whole extracted firmware tree
  (executables plus scripts and `.conf`/`.json`/`.xml`/`.prop`/`.ini`-style configuration): URLs of every common
  scheme (http(s), ws(s), mqtt(s), coap(s), ftp, rtsp...), host names validated against the Public Suffix List,
  IPv4 and IPv6 literals, `sha256/` certificate pins, and embedded PEM or DER certificates with their names, expiry
  and SPKI pin (a pin is linked to the certificate it pins). Version numbers, file and library names, XML namespace
  and schema URIs, licence URLs, netmasks and dotted identifiers are counted as noise, reversed-DNS names are
  `package`, and private, loopback, link-local, documentation and reserved names and ranges are labelled `local`
  with the reason. Each finding carries its string address and encoding (or text line), whether it was decoded in
  emulation (`decode`, reusing `string_decoding`), the functions referencing it and the networking APIs they call
  (`signal: network_code`). Findings group by registrable domain and by file; a directory scan pages by `cursor`
  under `max_files` and `timeout_ms`. `endpoint_blocklist` writes the chosen hosts or domains as a hosts file,
  dnsmasq (`address=` or `server=`), unbound, a plain domain list (Pi-hole, AdGuard Home) or an IP list, at domain or
  host level with allow/deny filters, to an absolute output path (never through a symlink; an existing file only
  when this tool wrote it, or with `overwrite`). Domain level widens a host only to the registrable domain the
  Public Suffix List gives, never to a public suffix or a shared cloud/CDN domain (`amazonaws.com`, Akamai, Fastly...),
  and on-network addresses, single-label names and public suffixes are never written. The Public Suffix List
  (MPL-2.0 data, compiled into the `psl` crate) is now listed in THIRD-PARTY-NOTICES. See
  [endpoint inventory and blocklists](docs/endpoint-inventory.md).
- Firmware filesystem images: the new `fs_list` and `fs_extract` file tools (group `carve`) list and extract
  SquashFS 4.0 (gzip, xz, lzma, lzo, lz4, zstd), ext2/3/4 (extents included), Android sparse images (unsparsed on
  the fly, the filesystem inside opened directly), full Android OTA `payload.bin` updates (REPLACE, REPLACE_BZ,
  REPLACE_XZ, ZERO; operation and partition SHA-256 checked; delta operations refused by name), cpio (newc) and tar.
  `image_offset` reads an image embedded in a larger file and `inner` opens nested ones (an OTA partition, an image
  inside an archive). Extraction writes only into a new or empty `output_dir`, refuses `..` paths, creates symlinks
  only when they stay inside it (never following them), skips device nodes, FIFOs and sockets, never writes setuid
  bits, and caps total bytes, file count, file size, compression ratio and nesting; it returns the executables it
  wrote, ready to open by path. Opening a filesystem image as a binary now points at `fs_list`. Every codec is pure
  Rust (new crate `rampage-unpack`, on `backhand` and `ext4-view`); nothing external is run. UBI/UBIFS images are
  recognised but not read yet. See [firmware filesystem images](docs/firmware-images.md).
  Hardened after a security review: a deep SquashFS tree is refused before backhand recurses into it, OTA extents
  may not overlap and the rebuild counts against `max_bytes`, synthesised zeros count against the compression ratio
  (`max_ratio` is an argument), a corrupt file is skipped with its reason rather than aborting the extraction, and
  `output_dir` must be absolute and not a symlink.
- Cortex-M decompilation (Raw projects and M-profile ELF firmware) keeps the callee prototypes and register effects
  it derives for the engine's life instead of deriving them again for every function, and what a function
  decompiles to no longer depends on what was decompiled before it. Every verdict is a property of the callee
  alone (what it reaches through direct calls, with fixed budgets: 64 functions for a prototype, 256 functions and
  16 calls deep for register effects); which derived callees a decompilation sees is fixed by the function itself
  (its direct callees in the order its flow finds the calls, while what they reach stays within 64 functions), and
  the rest are set aside while it is decompiled. Callee facts come from one scratch flow per function, which skips the jump-table recovery
  that following each registered callee paid. On these images every analysis also starts without the globals
  earlier analyses discovered and without Ghidra's memory of a previous analysis whose type propagation did not
  settle, two leaks that made output depend on history before this change too. On the stripped `embedded-libs-m0`
  fixture, `0x80092ca` decompiles in about 2 s instead of 6.5 s on a fresh engine (so in the isolated worker too),
  and all 549 functions on one engine in about 2 minutes instead of 22. Output changes on Cortex-M images only (66
  of those 549 functions): callees the old shared budget left unlocked now keep their arguments
  (`sub_80067b4()` becomes `sub_80067b4(x, y)`) or lose ones they never read, and a global is typed only by the
  function's own use (`&ram_200009cc + i * 5` can read as `i * 0x14 + 0x200009cc`). Other images are unchanged.
  The worker protocol version is bumped.
- `integrity_checks` confirms the values a fix writes with the device's own code: with `emulate` (the default),
  each value a fix writes, or would write in a preview, is run through the routine that confirmed its check over the
  range as the fix leaves it, the fix's earlier values included, and reports `device_check`: `agrees`, `disagrees` (also in
  `notes`) or `unconfirmed` with the reason (no routine confirmed the check, or the run gave no value). It never
  blocks a write.

## 1.4.0 (2026-11-15)

- Cortex-M ELF firmware decompiles like a Cortex-M Raw project: an ARM ELF whose build attributes
  (`.ARM.attributes`) name an M-profile CPU (profile `M`, or an M-only architecture such as v6-M or v7E-M) is
  decoded as M-profile with all executable memory Thumb, and a statically linked M-profile executable gets the
  Cortex-M decompiler settings (the peripheral and system ranges are volatile, so a reset-register store before an
  endless loop is kept; literal pools fold; flash words read through a formed address stay reads; region names for
  unnamed globals; callee inference). Its vector table
  (an `.isr_vector`/`.vectors` section, or the first words of flash, when the Reset vector is the ELF entry) seeds
  the interrupt handlers as functions, so stripped firmware finds handlers only the table names (embedded library
  identification on the owned stripped ELF fixtures now matches their Raw projects: 81 and 71 names, up from 80
  and 70). Recognition never uses load addresses: A-profile ARM Linux ELFs, PE and Mach-O are unchanged. An
  unreadable attributes section is a load warning. The analysis cache version is bumped.
- Static ELF32 ARM firmware executables (`ET_EXEC`, little-endian, no interpreter, dynamic section or loaded
  relocations, non-overlapping loadable segments) take byte patches in place as record version 3, so
  `integrity_checks` fixes a firmware ELF's checksum without converting it to a Raw project. Patches map through
  `PT_LOAD` file bytes only (never `.bss` or another zero-fill tail) and never touch headers or tables; any executable
  section is code, any other payload section needs `allow_data`. Version-1 and version-2 records load unchanged.
  `export_image` writes the patched ELF. ELF32 images that admission refuses still export unchanged.
- `export_image` `format: binary` on a little-endian ELF32 image lays its allocated sections out at their load
  addresses like `objcopy -O binary` (`.data` initial values in flash after the code; headers left out), using
  `p_paddr` only when the segments' physical ranges are disjoint. ELF64 keeps its segment layout.
- `integrity_checks` recognises table-less CRC-16 loops in ARM code whose polynomial (0xa001, 0x8408 and 0x1021) is
  one immediate (a Thumb or A32 `movw` with no `movt`, or a `mov` modified immediate) or a literal word read by a
  PC-relative load, as compilers emit at `-Os`; 0x8408 reports `crc16_kermit`. On an ELF32 whose sections load
  elsewhere than they run, `notes` says that checks over the flash image including them are not searched.
- Opening an Intel HEX or S-record file without `raw` now says which it looks like and gives the `raw` selector
  (`"format":"ihex"` or `"srec"`) to read it; the general headerless hint mentions `format` too.
- Fix: `evaluate_function` runs code and reads data in page 0 of a fixed-address image linked there (a Raw project,
  or an ELF executable with a segment at 0, as Cortex-M firmware often is) instead of stopping with
  `unmapped_fetch`; shared objects, PIEs, PE and Mach-O images keep the null-page guard.
- Fix: `integrity_checks` finds checks nested inside another check's range (a CRC-16 over a configuration block
  inside an image CRC-32): code evidence includes CRC tables whose address `movw`/`movt` forms and the addresses
  routines and their callers form with `movw`/`movt` or load through a constant base, and a dropped nested value is
  kept when the image's own routine computes it. Fixes and previews compute each value over the earlier planned
  writes, inner values first; an outer value over an inner check that would stay stale is reported as `blocked`,
  naming it; a stale dropped match, or a CRC routine with no matching check, is noted in `notes`.
- `evaluate_function` (and `function evaluate`) accepts a Raw project's `raw` selector, so a firmware image's own
  routines (a checksum, a decoder) can be run; processors the interpreter does not support, such as MSP430, are
  refused with the reason. `mmio`, with imported SVD register names, works as on an ELF image.
- Fix: decompiling a Cortex-M Raw image no longer folds flash words the code reads through an address it forms
  itself (`mov r1, #0xc80; ldr r1, [r1]`: a pairing token, a version, option bytes) into constants; literal pools
  still fold. The peripheral, external-device and system ranges (0x40000000-0x5fffffff, 0xa0000000-0xdfffffff,
  0xe0000000 and up) are volatile without an SVD too, so a register store before an endless loop
  (`ppb_e000ed0c = 0x5fa0004`, a reset request) is no longer dropped as dead, and every poll of a status register is
  shown. A volatile access with no symbol is named by its region (`periph_40011000`). The ARM address tracker
  follows `mov`/`movs` immediates and keeps r4-r11 across calls (AAPCS), so disassembly and xrefs resolve more
  loads and stores (on every ARM image; the analysis cache version is bumped). Decompiled output of other formats
  and architectures is unchanged.
- `string_decoding` also finds table-driven decoders: a loop with two byte loads, one through a base plus an index
  register (`ldrb w9, [x10, x9]`), and a byte store is a candidate ("table lookup") when a call site passes it
  encoded-looking data, so `evaluate: true` runs it on its blobs.

## 1.3.0 (2026-11-14)

Additions only; nothing in the stable surface changed.

- Embedded library signatures: identification of firmware (Cortex-M Raw projects and static Thumb ELF
  executables) also applies a bundled firmware set (1.3 MB, source `rampage-builtin embedded`) built from
  newlib and newlib-nano, libgcc, compiler-rt builtins, the FreeRTOS kernel and the STM32F4 HAL/LL across three
  Arm GNU Toolchain releases, five Cortex-M multilibs and five optimisation levels. Its hash scheme 3 treats Thumb
  literal pools as data (masking address-like words), records Thumb call targets for callee keys and leaves short
  accessors unnamed. On owned firmware built with a held-out GCC it names 31–51% of the library functions with no
  wrong name. `identify_functions` (and `function identify`, without `--apply`) accepts a Cortex-M Raw project's
  `raw` selector. See [embedded firmware set](docs/signature-corpus.md#embedded-firmware-set).
- `lock_mechanisms` (group `detection`, *experimental*) explains what can make a device refuse a repair:
  signature and MAC verification, challenge-response unlocks, unique-chip-ID binding, anti-rollback counters, debug
  and readout protection and fuse feature locks. A p-code dataflow over the functions near crypto constants,
  library names and SVD-named registers finds the branch each decision is made at, what it consults and what each
  path does (reset, halt, error return, a flag written), with evidence and a confidence; CRC and unkeyed digest
  checks, unused identity reads, debugger presence checks and crypto that decides nothing are listed as not locks.
  It explains only: no patch suggestions, no key extraction. Accepts a Cortex-M Raw project's `raw` selector. `find_crypto` also
  recognizes the PKCS#1 v1.5 DigestInfo prefixes for SHA-224/256/384/512. See
  [lock mechanisms](docs/lock-mechanisms.md).
- Fixed: `evaluate_function`'s `timeout_ms` now starts after the instruction decoder is built, so a cold
  language load no longer uses up a short run's budget (seen as `string_decoding` replays timing out).

## 1.2.0 (2026-11-14)

Additions only; nothing in the stable surface changed.

- `evaluate_function` runs common C library imports (`memcpy`, `memset`, `strlen`, `strcmp`, `strchr`, `malloc`,
  `free` and related functions, under their Mach-O, fortified and MSVC CRT names) as built-in models instead of
  stopping with `external_call`, and lists them in `stubbed`; `stubs: false` restores the old behaviour.
- `string_decoding` takes `evaluate: true` to run each candidate decoder on the blobs passed to it, replaying the
  call site, and reports printable output with the arguments and stop reason, labelled as emulation output.
- `debug_snapshot` takes `raw: true` to write one range of a stopped target as a flat binary, such as a
  microcontroller's flash read through OpenOCD, pyOCD, J-Link or QEMU, which then opens as a Cortex-M Raw project.
  The debug docs gain a Cortex-M probes section and the flash-dump recipe; a live QEMU test checks the dump against
  the loaded image.
- CMSIS-SVD peripheral maps (types group): `import_svd` previews, or with `apply` stores, a device's peripherals,
  registers and bit fields (`derivedFrom`, `dim` arrays, clusters, inherited sizes and reset values, enumerated
  values; bounded, no entity expansion), replacing an earlier import in one undo step. Decompiled MMIO accesses
  are volatile and read `TIMER0.CR = uVar1 | 0x21; /* CR: EN|MODE=Single_MATCH */`; disassembly comments, xref rows (with
  `access: read|write`) and `evaluate_function` faults name `PERIPHERAL.REGISTER`; those names resolve as
  addresses, and `xrefs` to a peripheral's name covers all its registers. `peripheral_access` lists peripherals
  with access counts, or one peripheral's registers with bit fields and the functions reading or writing each.
  `evaluate_function` takes `mmio` register values, so routines that poll a status register run. See
  [peripheral maps](docs/peripheral-maps.md).
- Firmware patching round trip (formats group): `integrity_checks` finds CRC-32 (IEEE, MPEG-2, STM32 word order,
  JAMCRC, CRC-32C), CRC-16/8, sum, XOR, Adler-32, Fletcher and SHA-256/MD5 fields with the ranges they cover, by
  bounded brute force over layout and code-referenced ranges, CRC tables and polynomials in code, and emulation of
  the image's own routine; it reports which checks the active patches broke and, with `fix: true`, writes the
  corrected values as patches in dependency order. `export_image` writes the patched image to a new file as Intel
  HEX or S-records (only changed data records re-encoded), the original binary file, the native file (optional PE
  CheckSum) or a flat binary. Raw projects now take `patch_bytes`, `revert_patch` and `list_patches` (patch record
  version 2). See [firmware patching](docs/firmware-patching.md).

## 1.1.0 (2026-11-14)

Additions only; nothing in the stable surface changed.

- Server instructions now say that `get_type` and `list_types` read Go runtime type data, stripped binaries
  included, as well as DWARF and PDB, so agents stop decoding Go type descriptors by hand.
- `evaluate_function` (core, experimental) runs a function of the image on integer and buffer arguments and
  returns its result, so agents stop simulating loops by hand. A p-code interpreter over the bundled Sleigh
  specifications executes x86, x86-64, AArch64, 32-bit ARM and Thumb, MIPS, PowerPC and RISC-V code with the
  binary's calling convention (cdecl/stdcall/fastcall/thiscall, System V, Win64, AAPCS, o32/n64, RISC-V and
  PowerPC), follows calls inside the image and names why a run stopped. CLI: `rampage function evaluate`.

## 1.0.0 (2026-11-14)

The first stable release. From here a breaking change to the stable surface in the
[stability policy](docs/stability.md) needs a new major version. The surface is the one rc.1 froze, extended since
rc.2 only by additions the policy allows: the core tools `file_layout`, `objc_sends`, `probe_compression` and
`transfer_annotations`, the experimental `exception_handlers`, and new optional arguments and result fields. No
tool, argument or result field was removed, renamed or made required, and no tool changed group.

Highlights since rc.2:

- Annotation transfer between builds: `transfer_annotations` matches functions one-to-one and carries names,
  comments, signatures, types and globals to a new build.
- A persistent analysis store: re-opening an analysed binary skips function discovery (experimental).
- Type layouts for stripped Go binaries from the Go runtime type descriptors, and DWARF layout lookup through
  `get_type`, by member path or byte offset.
- MSVC C++ PE metadata: vftables, exception tables and virtual-call slots in decompiled C.
- Objective-C message sends resolved to their selector and, where the receiver class is evident, the method that
  runs (`objc_sends`).
- Encrypted or packed code detection, and 544 packer, protector and compiler signatures converted from Detect It
  Easy.
- Cortex-M firmware (experimental): a headerless Raw profile with vector-table and pointer-table seeding, multiple
  regions, Intel HEX and S-record input, `file_layout` with compressed-container hints, and `probe_compression`.
- `search` completes on large images where it used to stop on its work budget, and the Rust toolchain is pinned.

### Added

- `transfer_annotations` (MCP; CLI `rampage annotation transfer`) carries an analysed build's annotations to a new
  build. Functions are matched one-to-one by exact bytes, symbol names, masked hashes, unique strings, call-graph
  position and neighbourhood, each with a confidence; ambiguous pairs are reported, never guessed. Preview is the
  default; `apply: true` writes undoable batches with a provenance entry, and existing annotations or real symbols
  in the target are reported as conflicts, never overwritten. It also lists changed, added and removed functions.
  On zlib 1.2.13 → 1.3, stripped, every build had zero false matches; shared libraries transferred 100% of
  unchanged functions' names and static builds about 90%. See [build diffing](docs/build-diffing.md).
- Objective-C message sends resolve to their selector and, where the receiver's class is evident from the code, to
  the method that runs: class references, `self`, `super` and `+alloc` results, looked up through categories and
  the superclass chain like the runtime does. Local overrides make a send `ambiguous`, an unknown receiver lists
  `candidates`, and a single target is never guessed. New `objc_sends` tool (CLI `rampage language objc-sends`);
  `xrefs` gains call rows for resolved and ambiguous sends, and listings and decompiled C name the selector and
  target at each send. On the owned fixtures every selector resolves and no send resolves to a wrong method.
- Stripped Go binaries (Go 1.16–1.27) have type layouts: `get_type` and `list_types` read the Go runtime type
  descriptors (`source: "go"`; `auto` falls back to them after the type library and DWARF). Structs come back with
  field names, offsets, tags and embedded fields, interfaces with their method sets, and named types with their
  methods; `member` follows promoted fields shallowest-first like Go. On a stripped 26 MB Go binary all 3,824 named
  structs that its unstripped twin's DWARF also describes match exactly. When nothing is found, `get_type` now names
  the sources it tried.
- `get_type` falls back to the binary's own DWARF when the type library has no such name (`source`: `auto`,
  `library`, `dwarf`), and can select a member by path (`init.busy`, `aDb[1].pBt`) or by `byte_offset`. A name index
  is built once per project and each lookup reads only the requested type and what it references, so the work per
  request does not grow with the binary: on a 7.9 MB SQLite build both previews used to stop on their budgets, and a
  lookup now answers in under 0.1 s. Nothing is imported. CLI: `rampage type layout`.
- Decompiling an MSVC C++ PE resolves virtual calls through recovered vftables when the object's class is known (a
  method's own `this`, or an analyst type named after the class): the call is annotated with its slot and candidate
  methods and keeps their shared prototype. On x86 such calls pass `this` in ECX (`__thiscall`); calls through C
  operation tables and other unresolved double loads keep the decompiler's default.
- MSVC C++ on x86 and x64 PE: vftables and `__CxxFrameHandler3` exception tables are read at load (bounded by a
  per-image work and memory budget). Virtual methods and catch/cleanup funclets seed function discovery; on owned
  clang-cl fixtures, function starts went from 33/79 (x64) and 32/79 (x86) to 79/79 against the PDB.
  `class_evidence` adds a paged `vftables` list. New experimental `exception_handlers` (MCP `formats`) pages try
  blocks with catch types, cleanups and thrown types. Validated on clang-cl output only; `__CxxFrameHandler4`
  (cl.exe x64 since VS2019 16.3) is reported as undecoded.
- Encrypted or packed code detection. Code is measured in 4 KiB windows; a stretch of at least 8 KiB with entropy
  ≥ 7.6 bits/byte and no more than 97% valid instructions is reported as `encrypted_or_packed_code` in `triage`,
  `triage_report` and `binary_info`, and function discovery stops at it, so a protected binary no longer lists
  thousands of noise functions. Clear code (a packer's stub, a firmware loader before a compressed stage) is still
  explored from the entry point. `list_functions` reports skipped stretches as `unexplored_code`; `decompile`
  refuses addresses inside them unless `explore_encrypted: true`. No fixture's normal code comes close to the
  thresholds. A Mach-O protector signature for PACE (Eden/Fusion) is added to the bundled detection database.
- 544 packer, protector, cryptor, compiler, installer, linker and SFX signatures converted from Detect It Easy (MIT,
  pinned commit, authors credited per signature) join the bundled detection database. Only conditions rampage can
  test exactly are converted (entry patterns that follow jumps, bytes at file offsets or the overlay, exact
  library/import/export names, bit width); patterns copied or truncated from PeID's database are dropped. Matches
  name their source and the DIE script. `tools/die_signatures.py` regenerates the data and reports what it skips.
- `file_layout` (MCP, `core`) and `binary layout` map any regular file, or a range of up to 64 MiB, without a
  loader: 0xff/0x00/repeated-byte fill and occupied regions with per-region SHA-256 and entropy, per-block
  entropy with high and low spans, printable-string clusters, the range's SHA-256, and labelled heuristic hints
  such as Cortex-M vector-table candidates. Capped lists report totals and a continuation range. See
  [file layout](docs/file-layout.md).

### Changed

- `search` scales to large images: `functions_referencing` a string finds the string first and decodes only the
  blocks holding a matching reference, and wildcard byte patterns prefilter on their longest fixed run. On a 26 MB
  stripped Go binary both used to stop on their work budget; they now complete. In Go images a string target's text
  ends where the next code-referenced literal begins, so packed literals no longer match each other's text.
- `function_graph` pages oversized functions by whole blocks (`block_offset`, `blocks_next_offset`) instead of
  refusing them; edges keep whole-function block indices.
- 32-bit x86 ELF PIC PLT stubs (`jmp [ebx+disp]`) are named `name@plt` through `.got.plt`, so decompiled
  dispatchers in i386 shared objects show the called import instead of `sub_…`.
- MCP accepts unambiguous argument aliases (`address`/`addr`/`ea` for `at`, `length`/`len` for `size`,
  `file`/`file_path`/`filename`/`binary` for `path`) and decimal or `0x` strings for integer arguments, so a client
  that calls a tool before loading its schema no longer needs a retry. `xrefs` with `at` still asks for `to` or
  `from`.
- Go images: string headers (`{ptr, len}` pairs) in data give literals referenced only from data their own start
  and length. `list_strings` reports `header_length`, and string matching ends a literal at its header length when
  code references agree with it. On a 26 MB Go binary, literal starts went from 10,709 to 17,700.
- ARM and AArch64 `disassemble` and `function_graph` rows carry `immediates_hex` (for example `0x78e` beside
  `#1934`); the CLI and desktop listings append it as `; 0x78e`. Instruction text, and so operand-glob search, is
  unchanged.
- Raw projects hash their image once per open instead of on every call; drift checks still run per call.
- Raw projects check their analysis binding once per query rather than once per result row: `xrefs --to` with
  5,000 rows on a Sleigh Raw image dropped from about 100 s to under 2 s. Search, call context, tracing, string
  decoding and batch signatures use the same path.
- `class_evidence` pages `rtti_classes` (`rtti_class_offset`/`rtti_class_limit`, 50 by default) and lists classes
  seen only as bases (`source: "rtti_base"`); a client that read the whole list must follow
  `rtti_classes_next_offset`.
- Debug-type import accepts PDBs linked with identical-code folding (`/OPT:ICF`): procedure records that disagree at
  one address are omitted with a warning instead of failing the import.
- PDB name import no longer rejects a whole PDB over conflicting names. Decorated MSVC names become aliases of the
  plain name (templates, operators and overloads keep their decorated name), identical-code-folded publics become
  aliases, and names that collide or are not valid labels are omitted with a warning. See
  [PDB symbols](docs/pdb-symbols.md).
- Function discovery no longer splits a function first reached by a tail call (`b.w f`) at its internal join
  points: callers that explored such a function are re-explored once it becomes a start, before shared tails are
  counted. On a generated 6,000-function Cortex-M image this removes 2,232 bogus starts; starts on other
  binaries are unchanged.
- Decompiler output on every format names otherwise unnamed globals from a unique data symbol of the binary
  (`__hwcap` instead of `xRam00031248`).
- `rust-toolchain.toml` pins Rust 1.100.0, with the `llvm-tools` component and the `wasm32-unknown-unknown` target
  CI needs, so a new stable release cannot change lints under CI. rustup installs that toolchain for a source
  build.

### Firmware

The Cortex-M Raw profile and everything its `raw` selector adds are experimental, like every Raw profile other
than MSP430 and AVR8.

- Experimental Raw Project profile `ARM:LE:32:Cortex` for headerless Cortex-M (ARMv6-M/ARMv7-M Thumb) images, with
  aliases such as `cortex-m4`, `thumb` and `armv7m`. It uses the native ARM decoder in Thumb mode, so listing,
  cross-references, search and decompilation (ARM v8 Thumb with its reviewed C model) work as for ARM ELF. Input
  may be up to 4 MiB for this profile; Sleigh profiles keep 128 KiB.
- `"vector_table": true` (or an address) in the `raw` selector reads the Cortex-M vector table: Reset becomes the
  entry and the other Thumb handlers seeds, and `binary_info` reports every word with its verdict under
  `raw.vector_table`, with a labelled, never applied base-address suggestion when the handlers fall outside the
  asserted mapping. One call with path, profile and base address now opens a firmware image.
- The Cortex-M profile decodes the M-profile instruction set: `MRS`/`MSR` special registers (`msp`, `psp`,
  `primask`, `basepri`, `basepri_max`, `faultmask`, `control`, ...), which used to stop discovery as invalid
  instructions, and no A32 state or A-profile-only instructions (BLX to A32, Advanced SIMD, SETEND, ERET, ...).
  Odd-aligned string literals are not taken for Thumb function pointers. `inspect_raw_code` stays A-profile.
- `"pointer_tables": true` in the Cortex-M `raw` selector seeds discovery from tables of code pointers (plain
  arrays and 8/12/16-byte struct arrays). A table needs at least two distinct targets with strong evidence (a
  push of `lr`, or a decodable `bl` calling it); string-pointer arrays, switch tables and stray constants are
  refused. `binary_info` reports every table with its verdict and per-entry evidence under `raw.pointer_tables`.
  Off by default; repeat calls on the same image reuse the scan.
- Cortex-M Raw images can map several regions (experimental): `regions` adds up to 15 code, read-only data or
  writable RAM regions, each backed by a file range, by bytes decoded through the decoder provider (`lzss-4k`,
  `lzss`, `lz4-block`; nothing is written to disk) or by nothing (zero-filled RAM or MMIO). Calls, references and
  decompilation cross regions; loads from writable RAM are never folded. `format` `ihex` and `srec` read Intel HEX
  and Motorola S-records with every checksum verified; each contiguous run becomes a region and the start-address
  record becomes the entry or a seed. `binary_info` reports each region's source, SHA-256 and decode receipt.
- Raw interpretation identities move to `rampage-raw-interpretation-v5`, which binds every region and record input.
- The session's Raw project cache is also bounded by 64 MiB of input bytes.
- Decompiling a Cortex-M Raw image folds literal-pool loads to the addresses they hold, names unnamed globals by
  ARMv7-M region (`ram_`, `periph_`, `ppb_`, ...) unless the analyst renamed them, keeps caller values live across
  callees that never write a register (interprocedural register allocation), and locks callee parameter lists
  derived from the callees themselves, so call arguments are no longer dropped. Derived locks and caches are reset
  before each decompile, so output does not depend on earlier requests. This applies to Cortex-M Raw images only;
  the worker protocol is now 10. Shift-and-mask forms such as `ubfx` stay in
  Ghidra's equivalent `(x & 0xffff) >> 4` shape; see [Sleigh decoding](docs/sleigh-decoding.md).
- `file_layout` flags header-checked compressed components (`compressed_component_candidate`): a header word equal
  to the following payload's length plus a verifying byte-sum or CRC-32 field, or a packed payload ending at the
  range end or padding with a decoded-size word. Each hint names the field offsets and the checks that passed;
  `bounds.container_search` reports when its limits stopped the search.
- `probe_compression` (MCP `core`; CLI `binary probe-compression`) sweeps LZ4 block and 160 LZSS variants over an
  unknown stream within a work budget and deadline, and ranks candidates whose `decode_arguments` pass straight to
  `decode_file_range`. A candidate is "confident" only with a supplied output size and a clear score margin.
  `decode_file_range` gains the parameterised `lzss` codec and `lz4-block`; `lzss-4k` is unchanged.

### Experimental

- Release builds keep a persistent analysis store: function discovery (functions, blocks, cross-references and
  related facts) is saved to an SQLite file under the user cache directory (`rampage/analysis/`, owner-only) and
  reused when the same image is opened with the same analysis inputs by the same rampage build. Re-opening a 26 MB
  Go binary takes 0.13 s instead of about 1.7 s. Entries are verified before use and anything that does not
  verify is analysed fresh; `binary_info` reports `analysis_store` (hit, miss, rejected, disabled). Disable with
  `RAMPAGE_ANALYSIS_CACHE=off`; `RAMPAGE_ANALYSIS_CACHE_MAX_MB` bounds its size (1024 by default). Experimental.
- `exception_handlers` (MCP `formats`) is experimental: its row shape may change, and `__CxxFrameHandler4` tables
  are not decoded yet.

### Stability

- Contract snapshots now pin the result fields of every stable MCP group (`mcp-results-<group>.json`), not just
  `core` and `debug`. A tool that a group adds without a fixture exercising it fails the test, and
  `query_debugger`'s result envelope is pinned against a scripted bridge.

## 1.0.0-rc.2 (2026-11-09)

The second release candidate. The stable surface is unchanged from rc.1: no contract snapshot changed. This
candidate improves library identification only, which the [stability policy](docs/stability.md) counts as an
analysis improvement, not an API change.

### Library identification

- The bundled signature databases gain rows learned on the flywheel corpus (zlib, lz4, cJSON, zstd and Lua builds
  across compilers and optimisation levels), with operand fields wildcarded so one row covers more builds. On
  held-out library versions, for example, Lua 5.4.6 goes from 70 to 772 named functions and zstd 1.5.5 from 172
  to 348.
- A bundled call graph names unnamed callees of already named functions by their position in known call
  sequences, and only when the callee's own calls also fit. These names report the source
  `rampage-builtin call graph` and never replace a database match or an existing name.
- Precision is traded slightly for recall: on the ledgered final split the new rows gained about 37,000 correct
  names against 100 wrong ones. Names for libc and compiler-runtime functions can be an alias of the binary's own
  symbol (`lseek` for `__lseek`).
- Identification takes slightly longer on large binaries (about 0.16 s on the largest corpus binary).

### Experimental

- The flywheel corpus has a ledgered final split, a false-positive allowance earned by large gains, and an
  operator-only view of development cases. `rampage-eval bundle` gains `--arm`, `--arm-library`,
  `--arm-exclude`, `--call-graph` and `--final-reason`.

## 1.0.0-rc.1 (2026-11-06)

The first public release, as a release candidate for 1.0.0: the stable surface in the
[stability policy](docs/stability.md) is frozen unless the candidate turns up a problem, and 1.0.0 follows once it
runs without unplanned contract-snapshot changes. It summarises what rampage does; the
[roadmap](docs/plans/2026-10-16-ida-ghidra-parity-roadmap.md) and git history have the detail.

### MCP server

- `rampage server serve` (also `rampage mcp`) serves the Model Context Protocol over stdio. It needs no API key.
- Tools are grouped: `core` is listed at startup, and `enable_tools` lists and enables `detection`, `types`,
  `runtime`, `diagnostics`, `dotnet`, `carve` and `formats`. `--all-tools` lists every group from the start.
- Every tool has a result size cap, pages large results with explicit offsets and totals, reports omissions, and
  refuses unknown arguments with a one-line error naming its arguments.

### Analysis and decompilation

- ELF, PE and Mach-O loading, including universal binaries and explicitly selected embedded images.
- Recursive-descent function discovery, control-flow graphs, cross-references, strings, imports and exports, and
  non-returning call detection.
- Stripped Go function names from the pclntab; C++ class names and base classes from RTTI and vtables, including
  Mach-O chained fixups; Objective-C classes, methods and properties.
- C decompilation through the embedded Ghidra decompiler, with processor specifications bundled, run in a
  supervised `rampage-worker` process with time, memory and output limits when the worker is installed. Without
  it, decompilation runs in-process: the MCP server warns at startup, each `decompile` result names its
  `decompiler` (`supervised` or `in-process`), and `rampage server serve --require-worker` refuses to decompile
  without the worker.
- Guided reports: `triage_report`, `find_main`, `network_surface`, `persistence_surface`, `string_decoding` and
  `diff_builds` in `core`, and `find_crypto` in the `detection` group.

### Typing and annotations

- Names, comments, signatures, types and globals in an append-only annotation log beside the binary, shared by
  the MCP server, CLI and desktop UI, with undo, redo and atomic batches.
- Local variable and parameter renames and retypes by storage, a project type library, data and operand typing,
  stack-frame inspection, type propagation across direct calls, and checked DWARF and PDB type import.
- An investigation ledger (`record_finding`, `list_findings`) for findings, unknowns and open questions, with
  evidence and confidence.

### Search and patching

- Byte, text, regex, immediate, instruction and reference search with function context and resumable budgets.
- An assembler for an x86, x86-64 and AArch64 subset, checked byte patches kept in the annotation log, and export
  of the patched image to a new file.

### Formats and processors

- x86 and x86-64; AArch64, A32 and Thumb decoded from Arm's machine-readable specification; MIPS, PowerPC,
  RISC-V, SPARC, s390x and m68k through Capstone.
- Sixteen further processor families open as Raw Projects through Ghidra's Sleigh; MSP430 and AVR8 also
  decompile.
- Raw code windows for headerless images, explicit LZSS decoding of file ranges, and embedded-file carving.
- .NET metadata and CIL disassembly; Go build info and cargo-auditable dependency data; PE resources and load
  config; PyInstaller archives; WebAssembly module summaries; ZIP directory inventory.

### Library identification and detection

- Function signatures with bundled databases for x86-64, AArch64, i386 and A32/Thumb, plus user PAT files and
  explicitly configured Ghidra FunctionID databases; fuzzy candidates that never rename on their own.
- Packer, compiler and toolchain detection, YARA through yara-x, a file-scope subset of capa rules, capability
  tags and a crypto-constant database.
- Data packs extend all of these with data only, and move between machines as checked `.rpack` archives
  (`rampage pack export`, `import` and `diff`).

### Debugging

- The `debug` group connects to a GDB remote stub the operator started and allowed with `--debug-endpoint`:
  registers, memory, modules, snapshots, all-stop execution control, breakpoints and watchpoints, and binding to
  a static project for breakpoints by name and located stops. Live-verified against QEMU (Cortex-M3).
- Memory and register writes need `--debug-writes`, and kill needs `--debug-kill`. rampage never launches or
  attaches to a process.
- A read-only bridge to a stopped LLDB session, and runtime snapshot analysis.

### File formats and compatibility

- The annotation log's identity lines carry `"format": 1`; a reader refuses a log that declares a newer format
  instead of misreading it. Logs 0.1.x wrote are format 1 and keep opening.
- `.rpack` archives declare `min_rampage_version` instead of a rampage version range, and readers accept every
  archive of a format version they support. Archives 0.1.x exported keep importing; 0.1.x builds refuse new
  archives as having an unknown field.
- `rampage-pack.toml` and constants files take an optional `format_version` (absent means 1). Fields a reader
  does not know are ignored with a warning, a content kind it does not know is reported as unsupported, and a
  newer major is refused.
- Snapshot tests in `tests/contract/` pin the MCP tool schemas and result fields and the CLI commands, flags and
  `--json` fields; see [how the stable surface is checked](docs/stability.md#how-the-stable-surface-is-checked).

### Hosts and installation

- Supported hosts are macOS on Apple silicon, Linux x64 and Linux ARM64 (Ubuntu 24.04). Each release has prebuilt
  archives for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, and
  `tools/install.sh --archive` verifies an archive's checksum before installing it.

### Experimental

These ship in 1.0.0 but are outside the stability promise:

- The desktop UI.
- Apple `debugserver` and Windows targets through `gdbserver.exe` or `lldb-server`: implemented with protocol
  tests, not yet live-verified.
- Raw processor profiles other than MSP430 and AVR8.
- The heuristic flywheel: the `improve` group served with `--corpus`, `report_observation`, and the `rampage-eval`
  flywheel and bundle commands.
- `rampage-eval`, the evaluation and benchmark harness.
- The WebAssembly triage-component plugin host.

### Known gaps

[Known limits](docs/known-limits.md) lists them in full. In short:

- Hosts: macOS on Apple silicon is tested; Intel macOS is untested. Linux x64 and Linux ARM64 build and test in
  CI, and this is their first release. Windows is not supported as a host.
- Without `rampage-worker` installed, decompilation runs in-process. Decompiled C is not proof of correct
  recovery, and worker supervision is not an OS sandbox.
- Bundled signatures recognise the library builds they were made from, not every version of a library.
- On a 50 MB image, `search` for the functions referencing a string stops on its work budget; a text search
  followed by `xrefs` works.
- Not built yet: DEX/JVM, Intel HEX/SREC and multi-region firmware maps, object-file relocation, Swift metadata,
  C++ layout recovery beyond RTTI evidence, and incremental analysis for very large binaries.
- The annotation log has no compaction; a log at its size limits can only be read.
