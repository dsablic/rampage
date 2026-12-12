// SPDX-License-Identifier: Apache-2.0
// Call-argument fixture: a stripped, statically linked A32 executable built for the hard-float ABI (AAPCS-VFP). A
// constructor takes (this, name, block, float, float); its callers pass arguments kept in callee-saved registers
// (r4-r11, s16-s31) across other calls, so each argument register is set by a register copy. A float parameter is
// only copied and passed on, and a callee takes seven floats with one unused. Nothing else is linked.
#define NOINLINE __attribute__((noinline))
inline void *operator new(__SIZE_TYPE__, void *place) noexcept { return place; }

extern "C" {
volatile int sink;
volatile float fsink;
}
static char arena[256] __attribute__((aligned(8)));

struct Voice {
    NOINLINE Voice(const char *name, int block, float rate, float gain)
        : name(name), block(block), rate(rate), gain(gain) {}
    const char *name;
    int block;
    float rate;
    float gain;
};

extern "C" NOINLINE float scaled(float value) {
    fsink = value;
    return value * 2.0f;
}
extern "C" NOINLINE void note(int value) { sink = value; }

// Parameters kept across calls, and a float result kept across another call: every argument is a copy.
extern "C" NOINLINE Voice *make_voice(Voice *slot, const char *name, int block, float gain) {
    float rate = scaled(gain);
    note(block);
    Voice *voice = new (slot) Voice(name, block, rate, gain);
    note(0);
    return voice;
}

// The same constants for two constructions with a call between them.
extern "C" NOINLINE void pair(int which) {
    new (arena) Voice("left", 64, 44100.0f, 0.3f);
    note(which);
    new (arena + 32) Voice("right", 64, 44100.0f, 0.3f);
    note(which + 1);
}

extern "C" NOINLINE void pass_on(int block, float gain);
extern "C" NOINLINE void setup_mix(Voice *voice, int block, float level);

extern "C" void _start() {
    make_voice(reinterpret_cast<Voice *>(arena + 64), "lead", 48, 0.75f);
    pair(sink);
    pass_on(sink, fsink);
    setup_mix(reinterpret_cast<Voice *>(arena + 96), sink, fsink);
    for (;;) {
    }
}

// A float parameter that is only copied: kept across a call in s16, then passed on in s0.
extern "C" NOINLINE void pass_on(int block, float gain) {
    note(block);
    scaled(gain);
    note(0);
}

// Seven floats in s0-s6, the fifth unused, so the callee reads no s4; its caller passes its own `block` on in r1
// unchanged and float constants in the VFP registers.
extern "C" NOINLINE void mix(Voice *voice, int block, float a, float b, float c, float d, float unused, float f,
                             float g) {
    voice->block = block;
    voice->rate = a * f + b * g;
    voice->gain = c / d;
}

extern "C" NOINLINE void setup_mix(Voice *voice, int block, float level) {
    mix(voice, block, 1.0f, level, 3000.0f, 0.3f, 0.5f, 0.0159f, 2.0f);
    note(0);
}
