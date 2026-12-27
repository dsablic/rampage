/* A firmware library whose Thumb functions reach their data through literal pools, for signatures built from
 * 32-bit ARM code (build-thumb-library.sh): the pools hold addresses, which every link changes. */
typedef unsigned int u32;

static u32 events[8];
static u32 total;
static const char *const labels[4] = {"idle", "ready", "busy", "fault"};

/* One address in the pool, and enough code around it. */
u32 record_event(u32 kind, u32 weight)
{
    u32 slot = kind & 7;
    events[slot] += weight * 3 + 1;
    total ^= events[slot] << (kind & 3);
    return total;
}

/* Addresses beside a peripheral's, which stays where it is. */
u32 poll_device(u32 mask)
{
    volatile u32 *status = (volatile u32 *)0x40013800;
    u32 seen = 0;
    while ((status[0] & mask) == 0 && seen < 1000)
        seen++;
    events[1] = seen;
    return status[1] ^ seen;
}

u32 label_length(u32 state)
{
    const char *label = labels[state & 3];
    u32 length = 0;
    while (label[length] != 0)
        length++;
    return length + total;
}

/* One body but for what it calls: only the callee's name tells these two apart. */
u32 label_twice(u32 kind)
{
    return label_length(kind) + label_length(kind + 1) * 2;
}

u32 poll_twice(u32 kind)
{
    return poll_device(kind) + poll_device(kind + 1) * 2;
}

/* Five instructions and no address: too short once a pool is masked, and named by its exact bytes. */
u32 mix_words(u32 a, u32 b)
{
    return ((a ^ (b << 7)) + 0x55) * b;
}

/* As short, with an address: nothing safe to name it by in another link. */
void set_total(u32 value)
{
    total = value * 9 + 4;
}
