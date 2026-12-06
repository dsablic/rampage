// SPDX-License-Identifier: Apache-2.0
// The hashed arm's name rules (crates/rampage-api/src/flywheel/hash_arm.rs, Windows corpus slice 6) on an owned
// archive: deleting destructors of three classes of one size (an internal-linkage class, whose deleting destructor
// has only a procedure name; a class whose destructor is out of line; one whose destructor is inlined into it).
// Built by build.sh; no header and no runtime library.

void* operator new(decltype(sizeof 0) size);
void operator delete(void* pointer, decltype(sizeof 0) size) noexcept;
extern "C" void rules_sink(void* pointer);

namespace {
struct Local {
    virtual ~Local();
    long fields[5];
};
__declspec(noinline) Local::~Local() { rules_sink(fields); }
}  // namespace

struct Outlined {
    virtual ~Outlined();
    long fields[5];
};
__declspec(noinline) Outlined::~Outlined() { rules_sink(fields); }

struct Inlined {
    virtual ~Inlined() {}
    long fields[5];
};

void* rules_make(int kind) {
    if (kind == 0) return new Local;
    if (kind == 1) return new Outlined;
    return new Inlined;
}
