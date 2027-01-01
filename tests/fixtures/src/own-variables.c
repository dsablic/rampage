// SPDX-License-Identifier: Apache-2.0
// Position-independent code that loads the addresses of its own variables from the global offset table, whose words only
// the dynamic linker fills in. Built by build-own-variables.sh.
int counter;
int limit = 40;
const char *label = "ready";

int step(int by) {
    if (counter + by > limit) return -1;
    counter += by;
    return counter;
}

const char *name(void) { return label; }

void _start(void) {
    step(3);
    name();
    for (;;) {}
}
