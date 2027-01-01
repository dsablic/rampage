// SPDX-License-Identifier: Apache-2.0
// Functions that pass, store and return the addresses of global variables. Built by build-addresses.sh.
long counter;
int table[8];
struct { int a, b; } pair;

int take(void *at) { return *(volatile char *)at; }
int takes(int count, int *first, void *second) { return *(volatile int *)first + *(volatile char *)second + count; }

int passed(void) { return take(&counter) + 1; }
int several(void) { return takes(2, table, &pair) + 1; }
long *returned(void) { return &counter; }
void stored(long **to) { *to = &counter; }
int indexed(int at) { return table[at] + pair.b; }

void _start(void) {
    long *to;
    stored(&to);
    *returned() = passed() + several() + indexed(1);
    for (;;) {}
}
