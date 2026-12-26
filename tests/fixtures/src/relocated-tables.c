/* A shared library whose data alone names most of its functions, beside an interpreter whose data names labels inside
   it, and, in Thumb, a switch whose cases call functions of their own. Built by ../build-relocated-tables.sh. */
#define EXPORT __attribute__((visibility("default")))
#define ALONE static __attribute__((noinline))

extern int outside(int);
volatile int state;

/* Opens a frame, saves registers and calls. */
ALONE int device_open(int *device, int flags) {
    int first = outside(device[0] + flags);
    int second = outside(device[1] + first);
    return first * second + device[2];
}

/* Leaves: nothing saved, nothing on the stack. */
ALONE int device_ready(int *device) { return device[3] == 7; }
ALONE int device_count(int *device, int step) {
    int total = 0;
    for (int at = 0; at < step; at++)
        total += device[at] ^ step;
    return total;
}

/* Passes the call on through a pointer. */
ALONE int device_forward(int (**device)(int), int value) { return device[1](value + 1); }

/* Only `device_open`'s neighbour in the table calls it. */
ALONE int settle(int value) {
    state = value * 3;
    return outside(state);
}
ALONE int device_close(int *device) { return settle(device[5]) + settle(device[6]); }

#ifdef __thumb__
/* The cases come from a table of bytes, whose entries do not say that they are Thumb. No export stands before this code
   to say it either. */
#define CASE(n) \
    ALONE int case_##n(int a, int b) { \
        state = a * (n + 3); \
        return outside(b - n) + state; \
    }
CASE(0) CASE(1) CASE(2) CASE(3) CASE(4) CASE(5)
ALONE int choose(int which, int a, int b) {
    switch (which) {
    case 0: return case_0(a, b) + 1;
    case 1: return case_1(a, b) * 3;
    case 2: return case_2(b, a) - 9;
    case 3: return case_3(a, a) ^ 5;
    case 4: return case_4(b, b) | 2;
    case 5: return case_5(a, b) & 77;
    }
    return outside(which) - outside(a);
}
#endif

struct operations {
    int (*open)(int *, int);
    int (*ready)(int *);
    int (*count)(int *, int);
    int (*missing)(void);
    int (*close)(int *);
    int flags;
};
EXPORT const struct operations device_operations = {device_open, device_ready, device_count, 0, device_close, 0x1234};

/* Names beside handlers, so no two code pointers touch. */
ALONE int command_help(int value) { return value + 40; }
ALONE int command_reset(int value) {
    state = 0;
    return outside(value) - outside(state);
}
struct command {
    const char *name;
    void *handler;
};
EXPORT const struct command commands[] = {
    {"help", command_help},
    {"forward", device_forward},
#ifdef __thumb__
    {"choose", choose},
#endif
    {"reset", command_reset},
};

/* The table holds labels, which are no functions. */
EXPORT int interpret(const unsigned char *code, int value) {
    static const void *const labels[] = {&&stop, &&add, &&twice, &&call, &&skip, &&negate};
    int other = outside(value), third = outside(other);
#define NEXT goto *labels[*code++]
    NEXT;
add:
    value += other;
    NEXT;
twice:
    value *= 2;
    NEXT;
call:
    value = outside(value + third);
    NEXT;
skip:
    code++;
    NEXT;
negate:
    value = -value;
    NEXT;
stop:
    return value + other * third;
}
