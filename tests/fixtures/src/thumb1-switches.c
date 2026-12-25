/* Thumb-1 switches in the forms compilers give them: GCC's __gnu_thumb1_case_* helpers for bytes and halfwords,
   signed and not, and Clang's offsets added to PC. Each case calls a function that nothing else calls. */
volatile unsigned event;
#define LEAF(name, value) __attribute__((noinline)) void name(void) { event ^= value; }
#define STEP(k) event = event * (k) + 1;
#define STEPS(k) STEP(k) STEP(k + 2) STEP(k + 4) STEP(k + 6) STEP(k + 8) STEP(k + 10) STEP(k + 12) STEP(k + 14)

LEAF(near_0, 0x51010101u)
LEAF(near_1, 0x51020202u)
LEAF(near_2, 0x51030303u)
LEAF(near_3, 0x51040404u)
LEAF(near_4, 0x51050505u)
LEAF(near_5, 0x51060606u)
LEAF(far_0, 0x51070707u)
LEAF(far_1, 0x51080808u)
LEAF(far_2, 0x51090909u)
LEAF(far_3, 0x510a0a0au)
LEAF(far_4, 0x510b0b0bu)
LEAF(far_5, 0x510c0c0cu)
LEAF(far_6, 0x510d0d0du)
LEAF(loop_0, 0x510e0e0eu)
LEAF(loop_1, 0x510f0f0fu)
LEAF(loop_2, 0x51101010u)
LEAF(loop_3, 0x51111111u)
LEAF(loop_4, 0x51121212u)
LEAF(loop_5, 0x51131313u)
LEAF(wide_0, 0x51141414u)
LEAF(wide_1, 0x51151515u)
LEAF(wide_2, 0x51161616u)
LEAF(wide_3, 0x51171717u)
LEAF(wide_4, 0x51181818u)
LEAF(wide_5, 0x51191919u)
LEAF(wide_6, 0x511a1a1au)

/* Byte offsets. */
__attribute__((noinline)) unsigned near(unsigned x) {
  switch (x) {
    case 0:
      near_0();
      return event + 0;
    case 1:
      near_1();
      return event + 1;
    case 2:
      near_2();
      return event + 2;
    case 3:
      near_3();
      return event + 3;
    case 4:
      near_4();
      return event + 4;
    case 5:
      near_5();
      return event + 5;
  }
  return 0;
}

/* Halfword offsets: the cases are long. */
__attribute__((noinline)) unsigned far(unsigned x) {
  switch (x) {
    case 0:
      far_0();
      STEPS(3) STEPS(103)
      break;
    case 1:
      far_1();
      STEPS(19) STEPS(119)
      break;
    case 2:
      far_2();
      STEPS(35) STEPS(135)
      break;
    case 3:
      far_3();
      STEPS(51) STEPS(151)
      break;
    case 4:
      far_4();
      STEPS(67) STEPS(167)
      break;
    case 5:
      far_5();
      STEPS(83) STEPS(183)
      break;
    case 6:
      far_6();
      STEPS(99) STEPS(199)
      break;
  }
  return event;
}

/* Byte offsets back to the head of a loop as well as ahead. */
__attribute__((noinline)) unsigned loop(const unsigned char *p) {
  for (;;) {
    STEP(3)
    switch (*p++) {
    case 0:
    case 9:
      continue;
    case 1:
      loop_0();
      break;
    case 2:
      loop_1();
      break;
    case 3:
      loop_2();
      break;
    case 4:
      loop_3();
      break;
    case 5:
      loop_4();
      break;
    case 6:
      loop_5();
      break;
    default:
      return event;
    }
    event += 77;
  }
}

/* Halfword offsets back to the head of a loop as well as ahead. */
__attribute__((noinline)) unsigned wide(const unsigned char *p) {
  for (;;) {
    STEPS(5) STEPS(35) STEPS(67)
    switch (*p++) {
    case 0:
    case 9:
      continue;
    case 1:
      wide_0();
      STEPS(7) STEPS(107)
      break;
    case 2:
      wide_1();
      STEPS(23) STEPS(123)
      break;
    case 3:
      wide_2();
      STEPS(39) STEPS(139)
      break;
    case 4:
      wide_3();
      STEPS(55) STEPS(155)
      break;
    case 5:
      wide_4();
      STEPS(71) STEPS(171)
      break;
    case 6:
      wide_5();
      STEPS(87) STEPS(187)
      break;
    case 7:
      wide_6();
      STEPS(103) STEPS(203)
      break;
    default:
      return event;
    }
    event += 78;
  }
}

void Reset_Handler(void) {
  static const unsigned char program[] = {1, 2, 3, 9, 0, 4, 5, 6, 7, 10};
  unsigned x = event;
  event = near(x) + far(x) + loop(program) + wide(program);
  for (;;) {
  }
}

extern unsigned stack_top[];
__attribute__((section(".vectors"), used)) void *const vectors[] = {stack_top, (void *)Reset_Handler};
