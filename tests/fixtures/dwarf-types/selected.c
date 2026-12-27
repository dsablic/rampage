// Types for the selected DWARF import: records that point at each other, a record known by name only, bit-fields,
// unnamed members, callbacks, over-aligned members and a flexible array. The fillers make the file more than the
// whole-file reader takes.
typedef unsigned char u8;
typedef unsigned int u32;
typedef enum { Idle, Running = 4, Stopped } State;

struct hidden;
typedef struct Device Device;
typedef struct Queue Queue;

typedef struct {
    int (*open)(Device *device, const char *name);
    void (*close)(Device *);
} Operations;

struct Queue {
    Device *owner;
    Queue *next;
    u32 used;
    u32 slots[];
};

struct Device {
    const Operations *operations;
    struct hidden *secret;
    State state;
    u32 ready : 1, mode : 3, count : 12;
    union {
        u32 word;
        u8 bytes[4];
    };
    _Alignas(16) u8 key[16];
    Queue *queue;
    volatile u32 errors;
};

__attribute__((noinline)) int device_open(Device *device, const char *name) {
    device->errors = 0;
    if (device->state != Idle) return -1;
    device->state = Running;
    return device->operations->open(device, name);
}

__attribute__((noinline)) u32 queue_total(const Queue *queue) {
    u32 total = 0;
    for (; queue; queue = queue->next) total += queue->used;
    return total;
}

__attribute__((noinline)) int device_log(Device *device, const char *format, ...) {
    return device->errors != 0 && format[0] != 0;
}

#define FILLER(n) \
    struct filler_##n { \
        int first, second_##n; \
        struct filler_##n *link; \
    }; \
    int filler_total_##n(struct filler_##n *it) { return it->first + it->second_##n; }
#define TEN(n) \
    FILLER(n##0) FILLER(n##1) FILLER(n##2) FILLER(n##3) FILLER(n##4) FILLER(n##5) FILLER(n##6) FILLER(n##7) \
    FILLER(n##8) FILLER(n##9)
TEN(1) TEN(2) TEN(3) TEN(4) TEN(5) TEN(6) TEN(7) TEN(8) TEN(9)
TEN(10) TEN(11) TEN(12) TEN(13) TEN(14) TEN(15)

void _start(Device *device, Queue *queue) {
    device->queue = queue;
    device_open(device, "x");
    device->count = queue_total(queue);
    device_log(device, "%d", 1);
}
