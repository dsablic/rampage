# Arguments and results against debug info, 2026-12-23

The first run of `rampage-eval arguments`: how often the C shows the wrong arguments or the wrong kind of result.
[How it is measured](../benchmarks.md#arguments-and-results-against-debug-info) describes the command, the corpus and
what is not scored. This is the baseline that later runs compare with; the full counts and every wrong case are in the
[JSON result](arguments-2026-12-23.json).

- rampage 1.22.1, a release build of commit `17403b2c`, binary SHA-256 `169c1b3c…9a29`, worker
  `bbf69cb7…6251`
- Corpus compiled by Homebrew clang 23.1.7: 18 builds, about 130 functions each
- 44 s with six decompilations at once on an Apple silicon Mac that was also doing other work

## Results

Parameters and calls read scored / right / missing / invented / halved. The first two numbers count functions or calls,
missing and invented count parameters or arguments, and halved counts parameters, or calls with an argument, shown with
one of their two registers. Results read scored / right / value shown as `void` / `void` shown as a value / halved, the
last being 64-bit results shown in one register, which are among the right ones. Variadic calls have no halved argument.
A call is right when nothing in it is missing, invented, halved or known to have a wrong value. Values read right /
wrong / leftover / not judged: the first two are arguments that the source gives as a constant, by the value the C shows
for them; leftovers are other arguments shown as a register nothing sets. The last column counts functions and calls
that could not be scored.

| Build | Parameters | Results | Calls | Variadic calls | Values | Unscored |
| --- | --- | --- | --- | --- | --- | --- |
| aarch64-O0 | 135 / 133 / 2 / 0 / 0 | 133 / 127 / 6 / 0 / 0 | 177 / 157 / 20 / 0 / 0 | 14 / 3 / 19 / 0 | 78 / 0 / 0 / 7 | 0 / 7 |
| aarch64-O2 | 129 / 119 / 10 / 6 / 0 | 127 / 120 / 5 / 2 / 0 | 142 / 123 / 20 / 2 / 0 | 9 / 2 / 11 / 2 | 65 / 0 / 0 / 12 | 5 / 47 |
| aarch64-Os | 129 / 120 / 10 / 2 / 0 | 127 / 120 / 5 / 2 / 0 | 142 / 123 / 20 / 2 / 0 | 9 / 2 / 11 / 2 | 65 / 0 / 0 / 12 | 5 / 47 |
| arm-hard-O0 | 135 / 115 / 15 / 8 / 0 | 127 / 120 / 7 / 0 / 8 | 177 / 137 / 33 / 7 / 2 | 14 / 3 / 17 / 2 | 73 / 0 / 1 / 11 | 0 / 9 |
| arm-hard-O2 | 129 / 105 / 22 / 7 / 0 | 121 / 115 / 4 / 2 / 7 | 144 / 106 / 34 / 7 / 2 | 9 / 2 / 11 / 2 | 59 / 0 / 1 / 14 | 5 / 46 |
| arm-hard-Os | 129 / 105 / 22 / 7 / 0 | 121 / 115 / 4 / 2 / 7 | 144 / 106 / 34 / 7 / 2 | 9 / 2 / 11 / 2 | 59 / 0 / 1 / 14 | 5 / 46 |
| mips32-O0 | 135 / 119 / 4 / 15 / 0 | 131 / 123 / 7 / 1 / 1 | 177 / 161 / 9 / 10 / 0 | 14 / 4 / 12 / 3 | 76 / 0 / 1 / 10 | 0 / 8 |
| mips32-O2 | 133 / 112 / 7 / 18 / 0 | 129 / 118 / 11 / 0 / 1 | 174 / 151 / 18 / 10 / 0 | 14 / 6 / 8 / 5 | 64 / 0 / 1 / 21 | 1 / 11 |
| mips32-Os | 133 / 112 / 7 / 18 / 0 | 129 / 118 / 11 / 0 / 1 | 174 / 151 / 18 / 10 / 0 | 14 / 6 / 8 / 5 | 64 / 0 / 1 / 21 | 1 / 11 |
| thumb-hard-O0 | 139 / 118 / 16 / 10 / 1 | 131 / 123 / 8 / 0 / 8 | 182 / 139 / 38 / 10 / 2 | 13 / 3 / 11 / 6 | 72 / 0 / 2 / 15 | 0 / 43 |
| thumb-hard-O2 | 133 / 109 / 19 / 8 / 1 | 125 / 116 / 7 / 2 / 8 | 146 / 110 / 30 / 7 / 3 | 8 / 2 / 9 / 2 | 65 / 0 / 1 / 10 | 5 / 90 |
| thumb-hard-Os | 133 / 109 / 19 / 8 / 1 | 125 / 116 / 7 / 2 / 8 | 146 / 110 / 30 / 7 / 3 | 8 / 2 / 9 / 2 | 65 / 0 / 1 / 11 | 5 / 84 |
| thumb-soft-O0 | 139 / 128 / 1 / 11 / 0 | 131 / 108 / 23 / 0 / 0 | 182 / 170 / 0 / 13 / 0 | 13 / 4 / 11 / 6 | 86 / 0 / 0 / 3 | 0 / 74 |
| thumb-soft-O2 | 133 / 121 / 4 / 9 / 0 | 125 / 97 / 26 / 2 / 1 | 146 / 136 / 2 / 10 / 0 | 8 / 2 / 9 / 2 | 69 / 0 / 0 / 9 | 5 / 121 |
| thumb-soft-Os | 133 / 121 / 4 / 9 / 0 | 125 / 97 / 26 / 2 / 1 | 146 / 136 / 2 / 10 / 0 | 8 / 2 / 9 / 2 | 69 / 0 / 0 / 9 | 5 / 115 |
| x86_64-O0 | 135 / 131 / 4 / 0 / 0 | 133 / 126 / 7 / 0 / 0 | 177 / 158 / 19 / 0 / 0 | 14 / 3 / 19 / 0 | 85 / 0 / 0 / 0 | 0 / 7 |
| x86_64-O2 | 129 / 116 / 12 / 10 / 0 | 127 / 111 / 7 / 9 / 0 | 142 / 121 / 22 / 2 / 0 | 9 / 2 / 11 / 2 | 63 / 0 / 0 / 14 | 5 / 48 |
| x86_64-Os | 129 / 116 / 12 / 10 / 0 | 127 / 111 / 7 / 9 / 0 | 142 / 121 / 22 / 2 / 0 | 9 / 2 / 11 / 2 | 63 / 0 / 0 / 14 | 5 / 48 |
| **total** | 2390 / 2109 / 190 / 156 / 3 | 2294 / 2081 / 178 / 35 / 51 | 2860 / 2416 / 371 / 116 / 14 | 196 / 52 / 207 / 47 | 1240 / 0 / 10 / 207 | 52 / 862 |

Counted apart, not as errors: 42 parameters the function never reads and the C leaves out, 204 wide parameters shown in
pieces, and 84 argument registers a variadic function saves and the C lists as parameters. In 68 calls the only absent
argument is one the callee never reads, and 189 calls pass a wide argument in pieces. 168 calls were compared by count
and size, because nothing says where their arguments are passed.

Values: 1,240 constants are right, none is shown with another value, and 25 are not shown at all (counted as missing).
10 other arguments are shown as a register nothing sets: six times the high half of a double on hard-float Arm
(`as_mix_dfi`), three times the double another call returned on MIPS (`as_putd(as_curve(x))`), and once a double
parameter the C does not declare. Of the 207 not judged, 142 are constants in calls whose shown arguments cannot be
placed in registers (most have an argument missing), so a wrong value there would not be seen; 36 are for a parameter
the callee never reads, which an optimised caller need not set; 18 are shown as a variable in writable memory or another
expression that is not plain; 6 are doubles shown by half; 1 is shown joined with its neighbour; and 4 are leftovers in
calls that cannot be placed. Arguments that are neither a constant nor a leftover are not compared: the C may name the
wrong variable and count as right.

Not scored:

| Reason | Count |
| --- | --- |
| Call to a compiler support routine (`__aeabi_dadd`), which has no debug info | 340 |
| Tail call the C does not show, its target's body being shown instead | 259 |
| The calling function is not one rampage starts a function at | 60 |
| Indirect and virtual calls | 72 |
| Call in the source with no call of its own in the code (merged or removed) | 38 |
| Call in the code and not in the C | 40 |
| Function, or call to one, whose signature the optimiser changed | 12 and 24 |
| Call to an inlined function | 12 |
| Arguments that fit the prototype in more than one way | 10 |
| Caller too large for the call list, its printed calls not telling which is which | 7 |
| Function rampage starts no function at (reached only by a tail call) | 40 functions |
| Result returned through a pointer; Arm constructors, which return `this` | 60 and 36 results |

## What goes wrong

- **Parameters only passed on are dropped**, with the matching arguments: on AArch64 `as_set_gain_mark(stage, gain)`
  is `void f(void)` calling `sub_21023c()`. Doubles in `d0` fare worst on hard-float Arm.
- **Variadic arguments are dropped**: `as_die("mode %d of %s", mode, name)` is `sub_210bf4()`, in every build but
  the MIPS ones, which lose only the second.
- **Leftover registers become arguments**: `as_open("data", 2)` gets a third, `extraout_r2`, in every build but
  the x86-64 and AArch64 `-O0` ones, and the function around it gains parameters.
- **The register skipped before a 64-bit pair is shown** on 32-bit Arm and MIPS: `f(int, long long)` has a
  second parameter in `r1`.
- **Doubles lose half on hard-float Arm**: `as_mix_ifdi(n, 1.5f, 2.5, n + 1)` is
  `sub_204d4(param_1,param_1 + 1,1.5,param_3,0.0)`, the leftover `s1` and then the low half of `2.5`. No
  call there to a function with a double parameter is right.
- **Results are lost when only stored or passed on**, soft-float ones most: 23 to 26 functions of about 130 on
  soft-float Thumb.
- **x86-64 functions that push `rax` to align the stack** return `in_RAX`.

## The 20 worst cases

The same mistake in several builds is listed once. `@r0` is the first integer argument register, `@f0` the first
float register (its single-precision halves on 32-bit processors) and `@s0` the first stack word.

```text
 1. argument value wrong (1) in 6 build(s), here arm-hard-O0 as_mix_calls at 0x208cc, argument-shapes.c:61:13
    C:     sub_20680(param_1,(float4)xRam00033568,param_3,fRam00033564);
    truth: as_mix_dfi(as_double, as_float, n); a @f0+f1 is not param_3, which nothing sets
 2. argument value wrong (1) in 3 build(s), here mips32-O0 as_chain_double at 0x21708, argument-shapes.c:207:39
    C:     sub_20218(in_f0_1);
    truth: as_putd(as_curve(x)); value @f0+f1 is not in_f0_1, which nothing sets
 3. argument value wrong (1) in 1 build(s), here thumb-hard-O0 as_warn_calls at 0x80008fa, argument-shapes.c:170:5
    C:     sub_80007a0(3,"level=%f",uVar2,iVar1);
    truth: as_warn(3, "level=%f", level); argument @r2+r3 is not in_d0, which nothing sets
 4. parameter invented (4) in 4 build(s), here x86_64-O2 as_check at 0x2019c0, argument-shapes.c:161
    C:     uint8 sub_2019c0(astruct_2019c0_RDI *param_1,xunknown4 param_2,xunknown8 param_3,xunknown8 param_4, xunknown8 param_5,xunknown8 param_6)
    truth: void as_check(struct_pointer stage @r0, int32 line @r1)
 5. parameter invented (4) in 3 build(s), here aarch64-O2 as_start_paths at 0x210e0c, argument-shapes.c:302
    C:     int4 sub_210e0c(xunknown8 param_1,int4 param_2,xunknown8 param_3,xunknown8 param_4,xunknown8 param_5,xunknown8 param_6)
    truth: void as_start_paths(struct_pointer stage @r0, int32 n @r1)
 6. variadic argument missing (3) in 18 build(s), here aarch64-O0 as_check at 0x211010, argument-shapes.c:163:26
    C:     sub_210bf4();
    truth: as_die("mode %d of %s", stage->mode, stage->name)
 7. variadic argument missing (3) in 18 build(s), here aarch64-O0 main at 0x212e98, types-corpus.c:125:13
    C:     iVar5 = sub_21266c(3);
    truth: t_sum_ints(3, vi, vi, vi)
 8. variadic argument missing (3) in 8 build(s), here aarch64-O0 as_warn_calls at 0x2110b8, argument-shapes.c:171:5
    C:     sub_210ce8(param_1,"%d %f %s");
    truth: as_warn(n, "%d %f %s", n, level * 2, "tail")
 9. parameter invented (3) in 6 build(s), here mips32-O0 t_mix at 0x232e4, types-corpus.c:60
    C:     float8 sub_232e4(float8 param_1,xunknown4 param_2,xunknown4 param_3,int4 param_4,xunknown4 param_5, float8 param_6)
    truth: float64 t_mix(float64 a @f0+f1, int32 b @r2, float64 c @s4+s5)
10. parameter invented (3) in 4 build(s), here thumb-hard-O0 as_warn_calls at 0x80008c0, argument-shapes.c:167
    C:     void sub_80008c0(int4 param_1,xunknown4 param_2,int4 param_3,xunknown4 param_4)
    truth: void as_warn_calls(int32 n @r0, float64 level @f0+f1)
11. argument invented (3) in 2 build(s), here thumb-hard-O0 as_start_paths at 0x8000fe0, argument-shapes.c:312:5
    C:     sub_80008c0(uVar2 + iVar1 + iVar3,0x20000020,extraout_r2_00,extraout_r3);
    truth: as_warn_calls(n, as_double)
12. argument missing (3) in 2 build(s), here thumb-hard-O0 pair at 0x80012ec, float-args.cpp:41:17
    C:     sub_8001450(0x20000060,0x8002046);
    truth: Voice("left", 64, 44100.0f, 0.3f)
13. argument invented (2) in 16 build(s), here aarch64-O2 as_start_paths at 0x210e9c, argument-shapes.c:310:10
    C:     iVar4 = sub_210664((uint1 *)s_path_2001c4,extraout_x1_00,iVar4);
    truth: as_open_calls("path")
14. parameter invented (2) in 16 build(s), here aarch64-O2 as_open_calls at 0x210664, argument-shapes.c:133
    C:     int4 sub_210664(uint1 *param_1,xunknown8 param_2,int4 param_3)
    truth: int32 as_open_calls(pointer path @r0)
15. argument missing (2) in 14 build(s), here aarch64-O2 as_two_steps at 0x210b18, argument-shapes.c:221:80
    C:     fVar1 = (float4)sub_210ae8();
    truth: as_step(stage, in)
16. argument missing (2) in 12 build(s), here arm-hard-O2 setup_mix at 0x21398, float-args.cpp:76:5
    C:     sub_213b4(1.0,param_1,3000.0,0.3,in_s4,0.0159,2.0);
    truth: mix(voice, block, 1.0f, level, 3000.0f, 0.3f, 0.5f, 0.0159f, 2.0f)
17. variadic argument missing (2) in 12 build(s), here aarch64-O0 main at 0x212eb4, types-corpus.c:125:47
    C:     fVar13 = (float8)sub_21278c(2);
    truth: t_average(2, vd, vd)
18. argument missing (2) in 9 build(s), here mips32-O0 as_mix_calls at 0x20820, argument-shapes.c:60:13
    C:     sub_204d4(xRam00034290);
    truth: as_mix_fif(0.25f, n, 3.0f)
19. argument missing (2) in 8 build(s), here aarch64-O2 as_set_gain_mark at 0x210450, argument-shapes.c:75:5
    C:     sub_21023c();
    truth: as_put_float(&stage->gain, gain)
20. parameter missing (2) in 8 build(s), here aarch64-O2 as_set_gain_mark at 0x210448, argument-shapes.c:74
    C:     void sub_210448(void)
    truth: void as_set_gain_mark(struct_pointer stage @r0, float32 gain @f0)
```

## Checking the scorer

At least 15 judgements of every class were read against source and disassembly, across all six processors: parameters
right, missing and invented, both wrong results, calls and variadic calls right, missing and invented, and parameters
unread or in pieces. The reasons for not scoring a case were only spot-checked. The calling convention computed for each
declared parameter also agrees with the registers clang's own machine code names in all the optimised builds. The checks
found six mistakes, all fixed before this run:

1. Calls were looked up by call site where the C's tokens carry the callee's address, so none was found.
2. MIPS float register halves were swapped, so a right parameter counted as one missing and one invented.
3. A 64-bit argument in two pieces beside a real extra one overstated the invented arguments.
4. A call whose arguments the engine did not list was read as a call without any.
5. A double shown by half passed as right.
6. The padding register before a variadic double passed as half of it.

An independent review with altered C and engine output found more, all fixed in this run:

1. On hard-float Arm a leftover register beside half of a double passed as the double in two pieces, and half a double
   in a large function passed as a whole one: 20 calls counted as right were wrong. Such pieces now need a register that
   shows where they are passed, or the call is not scored.
2. Constants were read from the engine's call list even where the C printed something else.
3. A register nothing sets passed as right.
4. A local assigned after the call, or only on another path, passed as its value.
5. Two calls to one function in one statement could swap their texts.
6. Results shown by half were not counted, and the comparison with a baseline did not show a change that left the
   numbers of errors alone.
7. The test passed when functions stopped decompiling, and the command succeeded when all of them did.

Of the constants, 24 right verdicts, four for each processor, were read against source and disassembly, and so were the
11 wrong ones an unfinished build gave, all on hard-float Arm. Every verdict the review's fixes changed was read as
well. The test suite now alters the C itself: with every printed argument replaced by an unknown name no constant stays
right, and with arguments reversed, dropped or replaced by leftovers, or with functions failing, the gate fails.
