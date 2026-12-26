/* Interpreters that jump through tables of label addresses, as Lua, Python and Ruby do. In position-independent code
 * the loader writes such a table, and nothing compares the index with its length. */
#define EXPORT __attribute__((visibility("default")))

/* The table is shorter than the mask lets through: behind its five labels lie the addresses of strings. */
EXPORT int run_masked(const unsigned char *code, int value) {
    static const struct {
        const void *labels[5];
        const char *names[5];
    } table = {{&&stop, &&add, &&twice, &&negate, &&square}, {"stop", "add", "twice", "negate", "square"}};
#define NEXT goto *table.labels[*code++ & 7]
    NEXT;
add:
    value += *code++;
    NEXT;
twice:
    value = value * 2 + 1;
    NEXT;
negate:
    value = 7 - value;
    NEXT;
square:
    value *= value;
    NEXT;
stop:
    return value + table.names[code[0]][0];
#undef NEXT
}

/* Every byte has its label. */
EXPORT int run_bytes(const unsigned char *code, int value) {
    static const void *const labels[256] = {
        &&stop, &&add, &&twice, &&negate, [4 ... 255] = &&unknown};
#define NEXT goto *labels[*code++]
    NEXT;
add:
    value += *code++;
    NEXT;
twice:
    value = value * 2 + 5;
    NEXT;
negate:
    value = 9 - value;
    NEXT;
unknown:
    value ^= 0x55;
    NEXT;
stop:
    return value;
#undef NEXT
}

/* A table of functions, each of which the jump calls: they are no labels of `dispatch`. */
static int first(int), second(int), third(int), fourth(int), fifth(int);
static int (*const handlers[])(int) = {first, second, third, fourth, fifth};

EXPORT int dispatch(unsigned kind, int value) {
    return handlers[kind & 7](value);
}

static __attribute__((noinline)) int first(int value) { return value * 3; }
static __attribute__((noinline)) int second(int value) { return value ^ 0x1234; }
static __attribute__((noinline)) int third(int value) { return value / 7; }
static __attribute__((noinline)) int fourth(int value) { return value - 99; }
static __attribute__((noinline)) int fifth(int value) { return value * value + 1; }
