// SPDX-License-Identifier: Apache-2.0
// Argument-scoring corpus, the C++ part (see argument-shapes.c): methods, a constructor and destructor, a virtual
// call, a result returned through a hidden pointer, references.
#define KEEP __attribute__((noinline))

extern "C" {
void as_put(int value);
void as_putf(float value);
void as_put_float(float *slot, float value);
}

struct Frame {
    float samples[6];
};

class Shaper {
public:
    KEEP Shaper(int rate, float drive) : rate_(rate), drive_(drive), last_(0) { as_put(rate); }
    KEEP virtual ~Shaper() { as_put(rate_); }
    KEEP virtual float process(float in) {
        last_ = in * drive_;
        return last_;
    }
    KEEP void setDrive(float drive) { as_put_float(&drive_, drive); }
    KEEP void setBoth(int rate, float drive) {
        rate_ = rate;
        setDrive(drive);
    }
    KEEP float drive() const { return drive_; }
    KEEP Frame frame(float scale) const {
        Frame out;
        for (int i = 0; i < 6; i++) out.samples[i] = last_ * scale;
        return out;
    }
    KEEP static int clamp(int value, int limit) { return value > limit ? limit : value; }

private:
    int rate_;
    float drive_;
    float last_;
};

KEEP float runShaper(Shaper &shaper, float in) { return shaper.process(in) + shaper.drive(); }

extern "C" KEEP void as_cpp(int n) {
    Shaper shaper(n, 0.5f);
    shaper.setBoth(Shaper::clamp(n, 48000), 0.25f);
    as_putf(runShaper(shaper, 1.0f));
    Frame frame = shaper.frame(2.0f);
    as_putf(frame.samples[n & 3]);
}
