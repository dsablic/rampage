/* Two versions of one invented program, for diff_builds: -DVERSION=1 and -DVERSION=2. Stripped, its functions can only
 * be paired by what they do. From 1 to 2:
 *   read_header   changes, and still uses a string nothing else does;
 *   scale         changes, and calls nothing: only its place among read_header's calls tells what it is;
 *   first, second are twins that nothing calls, so nothing tells which is which;
 *   legacy        goes and audit comes; they have nothing in common;
 *   checksum      stays as it is, at another address. */
#define KEEP __attribute__((noinline, used))
typedef unsigned int u32;

static const char header_error[] = "header: unexpected magic value";
volatile u32 output;

static KEEP void report(const char *text) {
    while (*text)
        output = (u32)*text++;
}

#if VERSION == 1
KEEP u32 legacy(u32 a) {
    for (int i = 0; i < 7; i++)
        a = (a << 3) ^ (a >> 5) ^ output;
    return a;
}
#endif

static KEEP u32 scale(u32 value) {
#if VERSION == 1
    return value * 3 + output;
#else
    return (value * 5 + output) ^ (value >> 4);
#endif
}

static KEEP u32 checksum(const unsigned char *data, u32 size) {
    u32 sum = 0x1505;
    for (u32 i = 0; i < size; i++)
        sum = sum * 33 ^ data[i];
    return sum;
}

static KEEP u32 read_header(const unsigned char *data, u32 size) {
#if VERSION == 1
    if (size < 4 || data[0] != 0x52) {
#else
    if (size < 8 || data[0] != 0x52 || data[1] != 0x50) {
#endif
        report(header_error);
        return 0;
    }
#if VERSION == 1
    return scale(data[2]) + checksum(data + 4, size - 4);
#else
    return scale(data[2] | data[3] << 8) + checksum(data + 8, size - 8);
#endif
}

KEEP u32 first(u32 a) {
    output = a;
    return output * 17 + (a >> 9);
}

KEEP u32 second(u32 a) {
    output = a;
    return output * 17 + (a >> 9);
}

#if VERSION == 2
KEEP void audit(const u32 *rows, u32 count) {
    while (count-- != 0 && rows[count] != 0xfeedu)
        output = rows[count] % 1000;
}
#endif

void _start(void) {
    static const unsigned char data[] = "RP\x01\x02 an invented record";
    output = read_header(data, sizeof data);
    for (;;)
        output++;
}
