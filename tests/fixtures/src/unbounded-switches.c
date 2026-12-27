// Switches with no comparison right before the jump through their table: the source says that there are no other
// values, or a comparison further up has seen to them. Built by build-unbounded-switches.sh; the tables follow each
// other, so that offsets read past the end of one still lead somewhere.
#define EXPORT __attribute__((visibility("default")))
#define ONLY default: __builtin_unreachable()

int volatile sink;

// The last value has the case of the first one again.
EXPORT int weigh(const unsigned char *kind, int x) {
  switch (*kind) {
  case 0: return x * 3 + 1;
  case 1: sink = x; return 7;
  case 2: return x / 5;
  case 3: return sink - x;
  case 4: return x * 3 + 1;
  case 5: sink = 2; return x ^ 0x55;
  case 6: return x << 4;
  case 7: return x * 3 + 1;
  ONLY;
  }
}

EXPORT int price(const unsigned char *kind, int x) {
  switch (*kind) {
  case 0: sink = 3; return x + 100;
  case 1: return x * 11;
  case 2: sink = x + 1; return 9;
  case 3: return x / 7;
  case 4: return sink + x;
  case 5: return x % 13;
  ONLY;
  }
}

// The source rules out 2 as well: that entry leads to a block without code, behind the last case.
EXPORT int rate(const unsigned char *kind, int x) {
  switch (*kind) {
  case 0: return x + 1;
  case 1: sink = x; return 3;
  case 3: return x * 21;
  case 4: return x / 9;
  case 5: sink = 5; return x - 8;
  ONLY;
  }
}

// Left out of the Mach-O image, whose last table is so the one of `rate`: another section follows.
#ifndef __APPLE__
__attribute__((noinline)) static int step(int x) {
  sink = x;
  return sink * 3;
}

// The comparison is there, but the calls lie between it and the jump.
EXPORT int settle(unsigned kind, int x) {
  if (kind > 5) return -1;
  x = step(x);
  if (x == 40) return 2;
  x = step(x + 1);
  if (x == 50) return 3;
  x = step(x + 2);
  switch ((unsigned char)kind) {
  case 0: sink = 6; return x - 3;
  case 1: return x * 7;
  case 2: sink = x; return 11;
  case 3: return x / 3;
  case 4: return sink * x;
  case 5: return x % 10;
  ONLY;
  }
}
#endif
