// SPDX-License-Identifier: Apache-2.0
// Functions that write global variables before or in a loop that never ends, as fault handlers do. Built by
// build-endless-loops.sh.
int fault, limit = 40, beats;

void fixed(void) {
    fault = 7;
    for (;;) {}
}

void checked(int value) {
    if (value > limit) {
        fault = value;
        for (;;) {}
    }
    beats = 1;
}

void beating(void) {
    fault = 9;
    for (;;) *(volatile int *)&beats = 1;
}

void _start(void) {
    checked(3);
    for (;;) {}
}
