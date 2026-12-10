// SPDX-License-Identifier: Apache-2.0
// Static initializers and a main for find_main's startup view (see build-startup-init.sh). Freestanding: nothing
// here runs; only the tables and references matter.

typedef unsigned long size_t;

static const char *volatile sink;
static volatile int counter;

__attribute__((noinline)) static void keep(const char *text) { sink = text; }

__attribute__((noinline)) static void open_port(void) { keep("/dev/ttyS1"); }

__attribute__((constructor)) static void count_only(void) { counter = 1; }

__attribute__((constructor)) static void port_setup(void) { open_port(); }

__attribute__((constructor)) static void banner(void) { keep("startup banner"); }

__attribute__((noinline)) static void load_config(void) {
    keep("/etc/app.conf");
    keep("config loaded");
}

int main(void) {
    load_config();
    return counter;
}

void _start(void) {
    main();
    for (;;) {
    }
}
