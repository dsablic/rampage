// SPDX-License-Identifier: Apache-2.0
// Functions whose own code does not say what they return, but whose callers do (build-used-results.sh).
#define KEEP __attribute__((noinline, used))

// Two values that two registers return.
#if __SIZEOF_LONG__ == 8
typedef struct {
  long first, second;
} pair_t;
#define PAIR(first, second) ((pair_t){(first), (second)})
#define FIRST(pair) ((pair).first)
#define SECOND(pair) ((pair).second)
#else
typedef long long pair_t;
#define PAIR(first, second) ((long long)(second) << 32 | (unsigned long)(first))
#define FIRST(pair) ((long)(pair))
#define SECOND(pair) ((long)((pair) >> 32))
#endif

volatile long input;
volatile long output;

#if defined(__x86_64__)
#define REGISTER "rdx"
#elif defined(__aarch64__)
#define REGISTER "x1"
#elif defined(__arm__)
#define REGISTER "r1"
#else
#define REGISTER "$3"
#endif

// Leaves something of no use in the second register.
#define LEAVE(value)                               \
  do {                                             \
    register long rest __asm__(REGISTER) = (value);  \
    __asm__ volatile("" : : "r"(rest));            \
  } while (0)

// Its caller uses one register.
KEEP long left(long a, long b) {
  long result = a * 9 + input;
  LEAVE(b + 5);
  return result;
}

// The same, but only a pointer leads here: nothing says whether the second register counts.
KEEP long pointed(long a, long b) {
  long result = a * 9 - input;
  LEAVE(b + 6);
  return result;
}
long (*volatile pointer)(long, long) = pointed;

// Its caller uses both.
KEEP pair_t both(long a) { return PAIR(a * 3, a + input); }

// One caller uses the first only, another one both.
KEEP pair_t either(long a) { return PAIR(a * 5, a - input); }

// Returned by another function, whose caller uses both.
KEEP pair_t inner(long a) { return PAIR(a * 7, a ^ input); }
KEEP pair_t outer(long a) {
  output = a;
  return inner(a + 1);
}

struct list {
  long *items;
  long count;
};

// Stores what it returns too.
KEEP long *added(struct list *list, long item) {
  long *place = list->items + list->count++;
  *place = item;
  list->items = place;
  return place;
}

// The same, but nobody asks.
KEEP void put(struct list *list, long item) {
  long *place = list->items + list->count;
  *place = item;
  list->items = place;
}

struct list list;

KEEP long uses(long a) {
  long sum = left(a, a + 1) + 1;
  pair_t pair = both(sum);
  sum += FIRST(pair) * SECOND(pair);
  sum ^= FIRST(either(sum));
  pair = either(sum + 2);
  sum += FIRST(pair) & (SECOND(pair) | 1);
  pair = outer(sum);
  output = added(&list, sum)[1];
  put(&list, sum);
  return sum + FIRST(pair) - SECOND(pair) * 3 + pointer(sum, 5);
}

void _start(void) {
  output = uses(input);
  for (;;) output = input;
}
