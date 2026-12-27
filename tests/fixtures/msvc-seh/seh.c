// SPDX-License-Identifier: Apache-2.0
// Structured exception handling for the scope-table reader: every kind of scope, alone and nested. Includes no
// header and calls nothing but its own functions and the language handler (see build.sh).

unsigned long _exception_code(void);
void *_exception_info(void);

volatile int sink;

#define KEEP __declspec(noinline)

KEEP int risky(int value) {
    sink = 100 / value;
    return sink;
}

KEEP void note(int value) { sink += value; }

KEEP int classify(unsigned long code, void *information) {
    sink ^= (int)code;
    return information != 0 && code == 0xC0000094UL;
}

// One `__except` whose filter is a constant.
KEEP int guarded_always(int value) {
    __try {
        return risky(value);
    } __except (1) {
        return -1;
    }
}

// One `__except` with a filter that runs code.
KEEP int guarded_filtered(int value) {
    int result = 0;
    __try {
        result = risky(value);
    } __except (classify(_exception_code(), _exception_info())) {
        result = -2;
    }
    return result;
}

// One `__finally`.
KEEP int guarded_finally(int value) {
    int result = 0;
    __try {
        result = risky(value);
    } __finally {
        note(value);
    }
    return result;
}

// A `__finally` inside an `__except`, then more code guarded by the outer scope only.
KEEP int guarded_nested(int value) {
    int result = 0;
    __try {
        __try {
            result = risky(value);
        } __finally {
            note(result);
        }
        result += risky(result);
    } __except (classify(_exception_code(), 0)) {
        result = -3;
    }
    return result;
}

int entry(void) {
    int value = sink;
    return guarded_always(value) + guarded_filtered(value) + guarded_finally(value) + guarded_nested(value);
}
