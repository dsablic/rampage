// A program whose only function with work to do is passed on as a pointer, and jumps through a table to the calls it
// makes: built for 64-bit MIPS, both PowerPCs, RISC-V and z/Architecture by build-switch-loop.sh,
// position-independent and stripped, with imports from a library made of the same source.

#ifdef SUPPORT_LIBRARY

int next_command(void) { return 0; }
void report(const char *text, int value) { (void)text, (void)value; }
void run(int (*body)(int)) { body(0); }

#else

extern int next_command(void);
extern void report(const char *text, int value);
extern void run(int (*body)(int));

#define COMMAND(name)                                                                                                  \
    static __attribute__((noinline)) void name(int count) {                                                            \
        for (int i = 0; i < count; ++i)                                                                                \
            report(#name, i);                                                                                          \
    }

COMMAND(open_door)
COMMAND(close_door)
COMMAND(ring_bell)
COMMAND(light_lamp)
COMMAND(start_clock)
COMMAND(stop_clock)

static int serve(int count) {
    for (;;) {
        switch (next_command()) {
        case 0: open_door(count); break;
        case 1: close_door(count + 1); break;
        case 2: ring_bell(count + 2); break;
        case 3: light_lamp(count + 3); break;
        case 4: start_clock(count + 4); break;
        case 5: stop_clock(count + 5); break;
        default: return count;
        }
        ++count;
    }
}

void _start(void) {
    run(serve);
    for (;;) {
    }
}

#endif
