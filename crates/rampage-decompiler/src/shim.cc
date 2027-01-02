// A C ABI over Ghidra's decompiler library. One handle holds a SleighArchitecture with an in-memory image
// spanning the loaded program's executable segments, so many functions decompile from a single setup.

#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "loadimage.hh"
#include "funcdata.hh"
#include "printc.hh"
#include "sleigh.hh"
#include "extensions.hh"
#include "tokens.hh"
#include "results.hh"
#include "local_variables.hh"
#include "system_calls.hh"
#include "type_hints.hh"
#include "type_library.hh"

#include <cstdlib>
#include <algorithm>
#include <bitset>
#include <cctype>
#include <cstring>
#include <functional>
#include <sstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <vector>

using namespace ghidra;

namespace {

// A segment of program bytes placed at a virtual address.
struct Segment {
    uintb base;
    std::vector<uint1> bytes;
    uintb size;
    bool readable;
    bool executable;
    bool writable;
};

// Backed bytes and declared zero-fill share a mapping; unavailable addresses never become data.
class MemImage : public LoadImage {
    std::vector<Segment> segments;
    AddrSpace *spaceid = nullptr;

    const Segment *segmentAt(uintb address) const {
        auto next = std::upper_bound(segments.begin(), segments.end(), address,
            [](uintb address, const Segment &segment) { return address < segment.base; });
        if (next == segments.begin()) return nullptr;
        const Segment &segment = *--next;
        return address - segment.base < segment.size ? &segment : nullptr;
    }

    int4 readPrefix(uint1 *output, int4 size, const Address &address, bool instruction) const {
        if (size <= 0) return 0;
        if (spaceid == nullptr || address.getSpace() != spaceid) return 0;
        uintb start = address.getOffset();
        int4 copied = 0;
        while (copied < size) {
            if (start > address.getSpace()->getHighest()
                || uintb(copied) > address.getSpace()->getHighest() - start) break;
            uintb at = start + copied;
            const Segment *segment = segmentAt(at);
            if (segment == nullptr || (instruction ? !segment->executable : !segment->readable)) break;
            uintb offset = at - segment->base;
            int4 amount = int4(std::min<uintb>(size - copied, segment->size - offset));
            uintb lastAvailable = address.getSpace()->getHighest() - at;
            if (uintb(amount - 1) > lastAvailable) amount = int4(lastAvailable + 1);
            if (output != nullptr) {
                size_t backed = offset < segment->bytes.size()
                    ? size_t(std::min<uintb>(amount, segment->bytes.size() - offset)) : 0;
                if (backed != 0) memcpy(output + copied, segment->bytes.data() + offset, backed);
                memset(output + copied + backed, 0, amount - backed);
            }
            copied += amount;
        }
        return copied;
    }

    void requireRange(int4 size, const Address &address, bool instruction) const {
        if (size < 0 || readPrefix(nullptr, size, address, instruction) != size) {
            std::ostringstream message;
            message << "Unavailable " << (instruction ? "instruction" : "data") << " at " << address.getOffset();
            throw DataUnavailError(message.str());
        }
    }

public:
    MemImage(std::vector<Segment> segs) : LoadImage("memory"), segments(std::move(segs)) {
        std::sort(segments.begin(), segments.end(),
            [](const Segment &a, const Segment &b) { return a.base < b.base; });
    }

    void attachToSpace(AddrSpace *id) { spaceid = id; }

    bool mapped(uintb address) const { return segmentAt(address) != nullptr; }
    bool backedCode(uintb address) const {
        const Segment *segment = segmentAt(address);
        return segment != nullptr && segment->executable && address - segment->base < segment->bytes.size();
    }
    bool dataRange(const Address &where, uintb size) const {
        if (spaceid == nullptr || where.getSpace() != spaceid) return false;
        uintb address = where.getOffset();
        if (size == 0 || size - 1 > UINT64_MAX - address) return false;
        uintb copied = 0;
        while (copied < size) {
            const Segment *segment = segmentAt(address + copied);
            if (segment == nullptr || segment->executable) return false;
            copied += std::min<uintb>(size - copied, segment->size - (address + copied - segment->base));
        }
        return true;
    }

    void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
        if (size < 0 || readPrefix(ptr, size, addr, false) != size)
            throw DataUnavailError("Data range is unavailable");
    }

    void loadInstruction(uint1 *ptr, int4 size, const Address &addr) override {
        requireRange(1, addr, true);
        memset(ptr, 0, size);
        readPrefix(ptr, size, addr, true);
    }

    void validateInstruction(int4 size, const Address &addr) override {
        requireRange(size, addr, true);
    }

    int4 loadString(uint1 *ptr, int4 size, const Address &addr) override {
        int4 copied = readPrefix(ptr, size, addr, false);
        if (copied == 0) throw DataUnavailError("String address is unavailable");
        return copied;
    }

    void getReadonly(RangeList &list) const override {
        if (spaceid == nullptr) return;
        for (const Segment &seg : segments) {
            if (seg.readable && !seg.writable && seg.size != 0) {
                list.insertRange(spaceid, seg.base, seg.base + seg.size - 1);
            }
        }
    }

    string getArchType(void) const override { return "memory"; }
    void adjustVma(long adjust) override {}
};

struct PointerTable {
    int4 slots;
    bool code;
    std::string name;
};

// The global scope, naming globals that have no symbol. An address rampage knows a name for (a data symbol or the
// analyst's name) takes that name, and one inside a named memory region takes the region's prefix and its address
// (`ram_20000004`), where Ghidra's default spells only the space and a type letter (`iRam20000004`). Names only:
// types stay inferred, so nothing here locks a type or a size.
class NamedGlobalScope : public ScopeInternal {
    std::map<uintb, std::string> labels;
    std::map<uintb, std::pair<uintb, std::string>> regions;  // first byte -> (last byte, prefix)
    std::map<uintb, uintb> strings;
    std::map<uintb, PointerTable> pointerTables;  // by first byte
    // Global symbols a decompilation discovered (Funcdata::mapGlobals), while `recording`.
    std::vector<Symbol *> discovered;

public:
    bool recording = false;

    explicit NamedGlobalScope(Architecture *architecture) : ScopeInternal(0, "", architecture) {}

    // A function symbol is never a discovered global: removing one would delete its Funcdata.
    void addSymbolInternal(Symbol *symbol) override {
        ScopeInternal::addSymbolInternal(symbol);
        if (recording && dynamic_cast<FunctionSymbol *>(symbol) == nullptr) discovered.push_back(symbol);
    }
    void removeSymbol(Symbol *symbol) override {
        discovered.erase(std::remove(discovered.begin(), discovered.end(), symbol), discovered.end());
        ScopeInternal::removeSymbol(symbol);
    }
    // Removes every discovered symbol; no function's analysis may still refer to one.
    void forgetDiscovered() {
        std::vector<Symbol *> symbols = std::move(discovered);
        discovered.clear();
        for (auto symbol = symbols.rbegin(); symbol != symbols.rend(); ++symbol) ScopeInternal::removeSymbol(*symbol);
    }

    void addLabel(uintb address, const std::string &name) { labels[address] = name; }
    // A known string: first byte -> length in bytes, its NUL included.
    void addString(uintb address, uintb length) { strings[address] = length; }

    // A named table of pointers, to code (a vtable's slot 0) or text: a constant that is its address prints by the
    // name.
    void addPointerTable(uintb address, PointerTable table) { pointerTables[address] = std::move(table); }

    // Likewise a known table's: a `code *[]` or `char *[]` symbol over it.
    SymbolEntry *pointerTable(const Address &addr) const {
        auto table = pointerTables.find(addr.getOffset());
        if (table == pointerTables.end()) return nullptr;
        TypeFactory *types = glb->types;
        int4 width = types->getSizeOfPointer();
        int4 slots = table->second.slots;
        if (findOverlap(addr, slots * width) != nullptr) return nullptr;
        auto *self = const_cast<NamedGlobalScope *>(this);
        std::vector<Symbol *> named;
        self->queryByName(table->second.name, named);
        if (!named.empty()) return nullptr;
        Datatype *target = types->getTypeCode();
        if (!table->second.code) target = types->getTypeChar(types->getSizeOfChar());
        Datatype *slot = types->getTypePointer(width, target, addr.getSpace()->getWordSize());
        // One slot is a variable (`stderr`) as much as a table: `&name` for its address, `name` for what it holds.
        Datatype *type = slots == 1 ? slot : types->getTypeArray(slots, slot);
        return self->addSymbol(table->second.name, type, addr, Address());
    }

    // A known string's first byte, where no symbol holds it, gets a `char[]` symbol over the string, so a constant
    // pointing there prints as the string literal (ActionConstantPtr, RulePtrsubCharConstant), as an untyped or
    // integer call argument, a variadic argument or a store, rather than as an integer. The literal needs the bytes
    // read-only (Ghidra's own check); a string in writable memory (a copied RAM region) prints by its name.
    SymbolEntry *findContainer(const Address &addr, int4 size, const Address &usepoint) const override {
        SymbolEntry *entry = ScopeInternal::findContainer(addr, size, usepoint);
        if (entry != nullptr || addr.getSpace() != glb->getDefaultDataSpace()) return entry;
        if (!pointerTables.empty()) entry = pointerTable(addr);
        if (entry != nullptr || strings.empty()) return entry;
        auto string = strings.upper_bound(addr.getOffset());
        if (string == strings.begin()) return nullptr;
        --string;
        uintb first = string->first;
        uintb length = string->second;
        // Only the first byte creates the symbol: an address inside (a table's base biased into the string's
        // bytes) stays a number unless the function also points at the start.
        if (addr.getOffset() != first || uintb(size) > length) return nullptr;
        Address start(addr.getSpace(), first);
        Address last(addr.getSpace(), first + length - 1);
        if (findOverlap(start, int4(length)) != nullptr) return nullptr;
        auto *self = const_cast<NamedGlobalScope *>(this);
        Datatype *character = glb->types->getTypeChar(glb->types->getSizeOfChar());
        Datatype *array = glb->types->getTypeArray(int4(length), character);
        // Where the use is no char pointer (a `uint1 *` parameter) the symbol's name is printed instead of the
        // literal: the analyst's name for the string, else one that carries the text, as Ghidra names strings
        // (`s_hard_fault_800028e`).
        auto label = labels.find(first);
        if (label != labels.end()) {
            std::vector<Symbol *> named;
            self->queryByName(label->second, named);
            if (!named.empty()) return nullptr;
            return self->addSymbol(label->second, array, start, Address());
        }
        std::ostringstream name;
        name << "s_";
        uint1 text[20] = {};
        int4 shown = int4(std::min<uintb>(length, sizeof(text)));
        try {
            glb->loader->loadFill(text, shown, start);
        } catch (const LowlevelError &) {
            shown = 0;
        }
        bool gap = false;
        for (int4 at = 0; at < shown && text[at] != 0; ++at) {
            if (std::isalnum(text[at])) {
                if (gap && name.str().size() > 2) name << '_';
                name << char(text[at]);
                gap = false;
            } else {
                gap = true;
            }
        }
        if (name.str().size() > 2) name << '_';
        name << std::hex << first;
        std::vector<Symbol *> named;
        self->queryByName(name.str(), named);
        if (!named.empty()) return nullptr;
        return self->addSymbol(name.str(), array, start, Address());
    }
    void addRegion(uintb first, uintb last, const std::string &prefix) {
        auto next = regions.lower_bound(first);
        if (next != regions.end() && next->first <= last) throw LowlevelError("Data regions overlap");
        if (next != regions.begin() && std::prev(next)->second.first >= first)
            throw LowlevelError("Data regions overlap");
        regions[first] = {last, prefix};
    }

    string buildVariableName(const Address &addr, const Address &pc, Datatype *ct, int4 &index,
                             uint4 flags) const override {
        bool global = (flags & (Varnode::addrtied | Varnode::persist)) != 0
            && (flags & (Varnode::unaffected | Varnode::input)) == 0
            && addr.getSpace() == glb->getDefaultDataSpace();
        if (global) {
            auto label = labels.find(addr.getOffset());
            if (label != labels.end()) return label->second;
            auto region = regions.upper_bound(addr.getOffset());
            if (region != regions.begin() && addr.getOffset() <= (--region)->second.first) {
                std::ostringstream name;
                name << region->second.second << '_' << std::hex << addr.getOffset();
                return name.str();
            }
        }
        return ScopeInternal::buildVariableName(addr, pc, ct, index, flags);
    }
};

// Most bytes between a setjmp and the call behind it; discovery stops well before.
constexpr uintb maximumResumeDistance = 0x10000;

// Most entries of a switch table discovery reads (rampage_arch::MAX_JUMP_TABLE_ENTRIES).
constexpr size_t maximumSwitchCases = 4096;

// Passes on the p-code of RISC-V with the source of `fmv.x.d` and `fmv.x.w` put right. The specification copies it to a
// temporary and loads that by its offset, but from the registers: whichever is there, and never the one it names.
class MoveEmit : public PcodeEmit {
    const Translate &translator;
    PcodeEmit &next;

public:
    MoveEmit(const Translate &translate, PcodeEmit &to) : translator(translate), next(to) {}
    void dump(const Address &address, OpCode code, VarnodeData *output, VarnodeData *inputs, int4 count) override {
        if (code == CPUI_LOAD && inputs[1].space == translator.getConstantSpace()
            && inputs[0].getSpaceFromConst() == translator.getSpaceByName("register")) {
            VarnodeData source{translator.getUniqueSpace(), inputs[1].offset, output->size};
            next.dump(address, CPUI_COPY, output, &source, 1);
            return;
        }
        next.dump(address, code, output, inputs, count);
    }
};

// Passes on the p-code of one SPARC instruction without the parts that never run. The specification simulates register
// windows in memory for whoever interprets it, unless a register says that a decompiler reads it, and has every call
// return at once if its delay slot restored the caller's window. Each such branch would be a block that Ghidra removes
// with a warning above the function.
class WindowEmit : public PcodeEmit {
    const VarnodeData &decompiles, &restored;
    PcodeEmit &next;
    int4 passedOver = 0;       // how many operations are still to be left out
    bool restores = false;     // whether the delay slot restored the window
    uintb outcome = ~uintb(0);  // the temporary that tells so after a call

public:
    WindowEmit(const VarnodeData &decompilesRegister, const VarnodeData &restoredRegister, PcodeEmit &to)
        : decompiles(decompilesRegister), restored(restoredRegister), next(to) {}
    void dump(const Address &address, OpCode code, VarnodeData *output, VarnodeData *inputs, int4 count) override {
        if (passedOver > 0) {
            --passedOver;
            return;
        }
        if (code == CPUI_CBRANCH && inputs[1] == decompiles && inputs[0].space->getType() == IPTR_CONSTANT) {
            passedOver = int4(inputs[0].offset) - 1;
            return;
        }
        if (code == CPUI_COPY && *output == restored) restores = inputs[0].offset != 0;
        if (code == CPUI_INT_EQUAL && inputs[0] == restored) {
            outcome = output->offset;
            return;
        }
        if (code == CPUI_CBRANCH && inputs[1].space->getType() == IPTR_INTERNAL && inputs[1].offset == outcome) {
            passedOver = restores ? 0 : 1;  // The return
            return;
        }
        next.dump(address, code, output, inputs, count);
    }
};

// The translator, with calls that are jumps in truth emitted as the jump, and what a FlowWalk finds. The decompiler's
// own code then needs to know nothing of them.
class JumpSleigh : public Sleigh {
    LoadImage *image;

    // `mov eax, N; call f; sub rsp, rax`: a frame of N bytes, which f only touches page by page. The compiler
    // specifications know a few such functions by name, which a stripped file lacks, and only those of Windows.
    struct StackProbe {
        bool found = false, atCall = false;  // whether the instruction is the call or the subtraction
        const char *size = nullptr;          // the register that holds the size
        uintb value = 0;                     // what it holds
    };

    // Passes on one instruction's p-code with its CALL replaced.
    class JumpEmit : public PcodeEmit {
        const JumpSleigh &sleigh;
        PcodeEmit &next;
        const StackProbe probe;
        bool called = false;  // whether the instruction was a system call, already passed on

    public:
        JumpEmit(const JumpSleigh &translator, PcodeEmit &emit, const StackProbe &stackProbe)
            : sleigh(translator), next(emit), probe(stackProbe) {}
        void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
            VarnodeData target;
            std::vector<VarnodeData> known;
            // What comes behind the call is how the specification says that it does not know what it does.
            if (called) return;
            const auto call = sleigh.systemCalls.find(addr.getOffset());
            if (call != sleigh.systemCalls.end()) {
                if (opc == CPUI_CALLOTHER || opc == CPUI_CALLIND) {
                    called = true;
                    sleigh.systemCall(addr, call->second, next);
                } else if (opc == CPUI_CBRANCH || (outvar != nullptr && outvar->space == sleigh.getUniqueSpace()))
                    next.dump(addr, opc, outvar, vars, isize);  // Its condition, without the return address
                return;
            }
            if (probe.found) {
                if (probe.atCall) return;  // With what it pushes
                const VarnodeData size = sleigh.getRegister(probe.size);
                known.assign(vars, vars + isize);
                for (VarnodeData &input : known)
                    if (input == size) input = {sleigh.getConstantSpace(), probe.value, size.size};
                vars = known.data();
            }
            if (opc == CPUI_CALLIND && isize == 1) {
                const auto slot = sleigh.slotJumps.find(addr.getOffset());
                if (slot != sleigh.slotJumps.end()) {
                    AddrSpace *const space = sleigh.getDefaultDataSpace();
                    target = {space, slot->second, sleigh.getDefaultCodeSpace()->getAddrSize()};
                    next.dump(addr, CPUI_BRANCHIND, nullptr, &target, 1);
                    return;
                }
            }
            if ((opc == CPUI_CALLIND || opc == CPUI_BRANCHIND) && isize == 1) {
                const auto known = sleigh.knownTargets.find(addr.getOffset());
                if (known != sleigh.knownTargets.end()) {
                    target = {sleigh.getDefaultCodeSpace(), known->second, sleigh.getDefaultCodeSpace()->getAddrSize()};
                    next.dump(addr, opc == CPUI_CALLIND ? CPUI_CALL : CPUI_BRANCH, outvar, &target, 1);
                    return;
                }
            }
            if ((opc == CPUI_CALL || opc == CPUI_BRANCH) && isize == 1
                && vars[0].space == sleigh.getDefaultCodeSpace()) {
                const auto stub = sleigh.stubTargets.find(vars[0].offset);
                if (stub != sleigh.stubTargets.end()) {
                    target = {vars[0].space, stub->second, vars[0].size};
                    vars = &target;
                }
            }
            if (opc == CPUI_CALL && isize == 1) {
                if (std::binary_search(sleigh.farJumps.begin(), sleigh.farJumps.end(), addr.getOffset())) {
                    next.dump(addr, CPUI_BRANCH, outvar, vars, isize);
                    return;
                }
                auto helper = sleigh.switchHelpers.find(vars[0].offset);
                if (helper != sleigh.switchHelpers.end()) {
                    sleigh.dispatch(addr, helper->second, next);
                    return;
                }
                if (sleigh.pcThunks && sleigh.takeAddress(addr, vars[0], next)) return;
            }
            next.dump(addr, opc, outvar, vars, isize);
        }
    };

    bool matches(uintb address, std::initializer_list<int> wanted) const {
        uint1 code[4];
        try {
            image->loadFill(code, int4(wanted.size()), Address(getDefaultCodeSpace(), address));
        } catch (const LowlevelError &) {  // Not in the image
            return false;
        }
        return std::equal(wanted.begin(), wanted.end(), code,
                          [](int byte, uint1 found) { return byte < 0 || byte == found; });
    }

    // The probe the instruction at `site` is part of.
    StackProbe stackProbe(uintb site) const {
        StackProbe probe;
        uint1 value[4];
        if (probes == Probes::none) return probe;
        if (probes == Probes::arm64) {  // mov x15, #N / 16; bl f; sub sp, sp, x15, lsl #4
            probe.atCall = matches(site, {-1, -1, -1, 0x94}) || matches(site, {-1, -1, -1, 0x97});
            const uintb call = probe.atCall ? site : site - 4;
            if (!matches(call + 4, {0xff, 0x73, 0x2f, 0xcb}) || !matches(call - 4, {-1, -1, -1, 0xd2})
                || !(matches(call, {-1, -1, -1, 0x94}) || matches(call, {-1, -1, -1, 0x97}))) return probe;
            image->loadFill(value, 4, Address(getDefaultCodeSpace(), call - 4));
            const uint4 word = value[0] | uint4(value[1]) << 8 | uint4(value[2]) << 16 | uint4(value[3]) << 24;
            probe.size = "x15";
            probe.value = word >> 5 & 0xffff;
            probe.found = (word & 0xffe0001f) == 0xd280000f && probe.value >= 0x100;
            return probe;
        }
        const bool wide = probes == Probes::x64;
        const auto subtracts = [&](uintb address) {
            return wide ? matches(address, {0x48, 0x29, 0xc4}) : matches(address, {0x29, 0xc4});
        };
        const auto callLength = [&](uintb address) {
            return matches(address, {0xe8}) ? 5 : matches(address, {0xff, 0x15}) ? 6 : 0;
        };
        uintb call = site;
        int length = callLength(site);
        probe.atCall = length != 0;
        if (!probe.atCall) {
            if (!subtracts(site)) return probe;
            length = matches(site - 11, {0xb8}) && callLength(site - 6) == 6 ? 6 : 5;
            call = site - uintb(length);
        }
        if (callLength(call) != length || !matches(call - 5, {0xb8}) || !subtracts(call + uintb(length))) return probe;
        image->loadFill(value, 4, Address(getDefaultCodeSpace(), call - 4));
        probe.size = wide ? "RAX" : "EAX";
        probe.value = value[0] | uint4(value[1]) << 8 | uint4(value[2]) << 16 | uint4(value[3]) << 24;
        probe.found = probe.value >= 0x1000;
        return probe;
    }

    // `mov reg, [esp]; ret`, with which position-independent 32-bit x86 code asks for its own address: what a call at
    // `site` does if that is at `target`. The compiler specification has fixups for these by name, which a stripped
    // file lacks, and Ghidra puts a warning above each function that uses one.
    bool takeAddress(const Address &site, const VarnodeData &target, PcodeEmit &emit) const {
        if (sparc) return addAddress(site, target, emit);
        uint1 code[4];
        try {
            image->loadFill(code, sizeof(code), Address(target.space, target.offset));
        } catch (const LowlevelError &) {  // Not in the image
            return false;
        }
        if (code[0] != 0x8b || (code[1] & 0xc7) != 0x04 || code[2] != 0x24 || code[3] != 0xc3) return false;
        static const char *const registers[] = {"EAX", "ECX", "EDX", "EBX", nullptr, "EBP", "ESI", "EDI"};
        const char *name = registers[code[1] >> 3];
        if (name == nullptr) return false;
        AddrSpace *memory = getDefaultDataSpace(), *constants = getConstantSpace();
        VarnodeData taken = getRegister(name), stack = getRegister("ESP");
        VarnodeData pushed[] = {{constants, uintb(uintp(memory)), sizeof(memory)}, stack};
        emit.dump(site, CPUI_LOAD, &taken, pushed, 2);
        VarnodeData popped[] = {stack, {constants, 4, 4}};
        emit.dump(site, CPUI_INT_ADD, &stack, popped, 2);
        return true;
    }

    // The same on SPARC, `retl; add %o7, reg, reg`: it adds the call's address, which the call left in %o7, to the
    // distance from there that the register holds.
    bool addAddress(const Address &site, const VarnodeData &target, PcodeEmit &emit) const {
        if (!matches(target.offset, {0x81, 0xc3, 0xe0, 0x08})) return false;
        const uint4 word = wordAt(target.offset + 4), number = word & 31;
        if (word != (0x8003c000 | number << 25 | number) || number == 0) return false;
        const char name[] = {"goli"[number >> 3], char('0' + (number & 7)), 0};
        if (number == 14 || number == 30) return false;  // The stack and frame pointers
        VarnodeData sum = getRegister(name);
        VarnodeData terms[] = {getRegister("o7"), sum};
        emit.dump(site, CPUI_INT_ADD, &sum, terms, 2);
        return true;
    }

    // What a call at `site` to a switch helper does (see rampage_decomp_switch_helper): the table lies behind the `bl`,
    // four bytes long.
    void dispatch(const Address &site, uint32_t kind, PcodeEmit &emit) const {
        AddrSpace *constants = getConstantSpace();
        AddrSpace *memory = getDefaultDataSpace();
        const bool words = kind == 4;
        const int4 size = words ? 4 : kind < 2 ? 1 : 2;
        const bool isSigned = words || kind % 2 == 0;
        uintb table = site.getOffset() + 4;
        if (words) table = (table + 3) & ~uintb(3);
        uintb temporary = getUniqueStart(Translate::INJECT);
        auto constant = [&](uintb value) { return VarnodeData{constants, value, 4}; };
        auto operation = [&](OpCode code, std::vector<VarnodeData> inputs, int4 width) {
            VarnodeData output{getUniqueSpace(), temporary, uint4(width)};
            temporary += 0x10;
            emit.dump(site, code, &output, inputs.data(), int4(inputs.size()));
            return output;
        };
        VarnodeData index = getRegister("r0");
        if (size != 1) index = operation(CPUI_INT_MULT, {index, constant(uintb(size))}, 4);
        VarnodeData slot = operation(CPUI_INT_ADD, {index, constant(table)}, 4);
        VarnodeData space{constants, uintb(uintp(memory)), sizeof(memory)};
        VarnodeData offset = operation(CPUI_LOAD, {space, slot}, size);
        if (!words) {
            offset = operation(isSigned ? CPUI_INT_SEXT : CPUI_INT_ZEXT, {offset}, 4);
            offset = operation(CPUI_INT_MULT, {offset, constant(2)}, 4);
        }
        VarnodeData target = operation(CPUI_INT_ADD, {offset, constant(table)}, 4);
        emit.dump(site, CPUI_BRANCHIND, nullptr, &target, 1);
    }

    // The call that a system call at `site` is, of the function at `function`, and the flag that says whether it failed.
    void systemCall(const Address &site, uintb function, PcodeEmit &emit) const {
        VarnodeData target{getDefaultCodeSpace(), function, getDefaultCodeSpace()->getAddrSize()};
        emit.dump(site, CPUI_CALL, nullptr, &target, 1);
        if (systemCallError.space == nullptr) return;
        VarnodeData operation{getConstantSpace(), ownOperation(1), 4}, flag = systemCallError;
        emit.dump(site, CPUI_CALLOTHER, &flag, &operation, 1);
    }

    // The index of one of the operations getUserOpNames adds.
    uintb ownOperation(size_t which) const {
        vector<string> names;
        Sleigh::getUserOpNames(names);
        return names.size() + which;
    }

public:
    // Call instructions that only jump (rampage_decomp_far_jumps), in order.
    std::vector<uintb> farJumps;
    // Functions that dispatch a switch, with their kind (rampage_decomp_switch_helper).
    std::map<uintb, uint32_t> switchHelpers;
    // Whether the code is 32-bit x86, where a call may only ask for its own address.
    bool pcThunks = false, sparc = false;
    VarnodeData decompiles, restored;  // SPARC: what WindowEmit looks for
    // The code in which stackProbe looks for one.
    enum class Probes { none, x86, x64, arm64 } probes = Probes::none;
    // Functions behind stubs, and where calls and jumps through a register go (rampage_decomp_call_targets).
    std::map<uintb, uintb> stubTargets, knownTargets;
    // Calls through a register that never return, in ascending order (rampage_decomp_final_calls).
    std::vector<uintb> finalCalls;
    // Calls that only jump to what a slot holds, with the slot (rampage_decomp_slot_jumps).
    std::map<uintb, uintb> slotJumps;
    // A `__builtin_setjmp`: the instruction that puts the stack pointer aside, the call or branch behind it, and where
    // it resumes (rampage_decomp_resumes).
    struct Resume {
        uintb save, site, target;
    };
    // The instruction with the branch to where a setjmp resumes: at its start, or behind its delay slot.
    struct ResumeEdge {
        uintb address, target;
        bool behindSlot;
    };
    // An edge is placed once an instruction is translated: the modes of the code are known by then.
    mutable std::vector<Resume> unplaced;
    mutable std::vector<ResumeEdge> edges;
    // The instructions that call the operating system, with the function each is a call of, and the register that is set
    // if a call failed, if there is one (rampage_decomp_system_call).
    std::map<uintb, uintb> systemCalls;
    VarnodeData systemCallError{nullptr, 0, 0};
    // PowerPC64: r2 and the address of the table of contents it holds, if that is known.
    VarnodeData tableRegister{nullptr, 0, 0};
    // The register that always reads as 0, where the specification reads it as any other.
    VarnodeData zeroRegister{nullptr, 0, 0};
    bool movesFloats = false;  // whether the p-code needs MoveEmit
    bool powerPC = false;
    bool isel = false;         // whether `isel` is translated here (see selects)
    uintb table = 0;
    // The walk through the function whose flow is being followed.
    rampage::FlowWalk *walk = nullptr;

    JumpSleigh(LoadImage *image, ContextDatabase *database) : Sleigh(image, database), image(image) {}

    // The language's operations, and those a resume and a system call are emitted with.
    void getUserOpNames(vector<string> &names) const override {
        Sleigh::getUserOpNames(names);
        names.push_back("__builtin_setjmp");
        names.push_back(rampage::systemCallFailed);
    }

    int4 oneInstruction(PcodeEmit &emit, const Address &address) const override {
        if (walk != nullptr) walk->checkTables();
        if (walk == nullptr || !walk->changes()) return translate(emit, address);
        rampage::RawInstruction raw;
        const int4 length = translate(raw, address);
        walk->visit(raw.operations, address, address + length);
        for (rampage::RawOperation &operation : raw.operations) operation.emit(emit);
        return length;
    }

private:
    // The instruction word at `address`; 0, which is none of PowerPC's, where there is none.
    uint4 wordAt(uintb address) const {
        uint1 code[4];
        try {
            image->loadFill(code, 4, Address(getDefaultCodeSpace(), address));
        } catch (const LowlevelError &) {  // Not in the image
            return 0;
        }
        uint4 word = 0;
        for (int4 i = 0; i < 4; ++i) word = word << 8 | code[isBigEndian() ? i : 3 - i];
        return word;
    }

    // PowerPC's `isel rD, rA, rB, bit`, which not every variant of the specification has.
    static bool selects(uint4 word) { return (word & 0xfc00003f) == 0x7c00001e; }

    // PowerPC's `bl 1f; .long ...; 1: mflr rN`, which takes the address of the word it jumps over. To save it, as a
    // function does, it would be r0.
    bool passesOverWord(uint4 word, uintb site) const {
        if (word != 0x48000009) return false;
        const uint4 target = wordAt(site + 8);
        return (target & 0xfc1fffff) == 0x7c0802a6 && target != 0x7c0802a6;
    }

    void passOverWord(const Address &site, PcodeEmit &emit) const {
        VarnodeData link = getRegister("LR"), held{getConstantSpace(), site.getOffset() + 4, link.size};
        emit.dump(site, CPUI_COPY, &link, &held, 1);
        VarnodeData target{getDefaultCodeSpace(), site.getOffset() + 8, getDefaultCodeSpace()->getAddrSize()};
        emit.dump(site, CPUI_BRANCH, nullptr, &target, 1);
    }

    // `rD = bit ? (rA or 0) : rB`, as Ghidra's quicciii.sinc says it.
    void select(const Address &site, uint4 word, PcodeEmit &emit) const {
        const auto general = [&](uint4 shift) {
            return getRegister("r" + std::to_string(word >> shift & 31));
        };
        VarnodeData result = general(21), chosen = general(16), other = general(11);
        if ((word >> 16 & 31) == 0) chosen = {getConstantSpace(), 0, chosen.size};
        const VarnodeData field = getRegister("cr" + std::to_string(word >> 8 & 7));
        const uintb temporary = getUniqueStart(Translate::INJECT);
        const auto scratch = [&](uintb index, uint4 size) {
            return VarnodeData{getUniqueSpace(), temporary + index * 0x10, size};
        };
        VarnodeData shifted = scratch(0, 1), bit = scratch(1, 1), clear = scratch(2, 1);
        VarnodeData kept = scratch(3, result.size);
        VarnodeData shift[] = {field, {getConstantSpace(), 3 - (word >> 6 & 3), 4}};
        emit.dump(site, CPUI_INT_RIGHT, &shifted, shift, 2);
        VarnodeData mask[] = {shifted, {getConstantSpace(), 1, 1}};
        emit.dump(site, CPUI_INT_AND, &bit, mask, 2);
        emit.dump(site, CPUI_COPY, &kept, &chosen, 1);
        emit.dump(site, CPUI_COPY, &result, &other, 1);
        emit.dump(site, CPUI_BOOL_NEGATE, &clear, &bit, 1);
        VarnodeData branch[] = {
            {getDefaultCodeSpace(), site.getOffset() + 4, getDefaultCodeSpace()->getAddrSize()}, clear};
        emit.dump(site, CPUI_CBRANCH, nullptr, branch, 2);
        emit.dump(site, CPUI_COPY, &result, &kept, 1);
    }

    // `if (__builtin_setjmp() != 0) goto target;`
    void resume(const Address &site, uintb target, PcodeEmit &emit) const {
        const uintb temporary = getUniqueStart(Translate::INJECT);
        VarnodeData operation{getConstantSpace(), ownOperation(0), 4};
        VarnodeData returned{getUniqueSpace(), temporary, 4};
        emit.dump(site, CPUI_CALLOTHER, &returned, &operation, 1);
        VarnodeData compared[] = {returned, {getConstantSpace(), 0, 4}};
        VarnodeData resumed{getUniqueSpace(), temporary + 0x10, 1};
        emit.dump(site, CPUI_INT_NOTEQUAL, &resumed, compared, 2);
        VarnodeData branch[] = {{getDefaultCodeSpace(), target, getDefaultCodeSpace()->getAddrSize()}, resumed};
        emit.dump(site, CPUI_CBRANCH, nullptr, branch, 2);
    }

    // Passes on p-code with every read of MIPS's `$zero` replaced by what it reads, 0. The specification does so for
    // most operands, but not for the base of a load or store: `sb $zero, 0($zero)`, which is there to crash.
    class ZeroEmit : public PcodeEmit {
        const VarnodeData &zero;
        AddrSpace *constants;
        PcodeEmit &next;

    public:
        ZeroEmit(const JumpSleigh &sleigh, PcodeEmit &to)
            : zero(sleigh.zeroRegister), constants(sleigh.getConstantSpace()), next(to) {}
        void dump(const Address &address, OpCode code, VarnodeData *output, VarnodeData *inputs,
                  int4 count) override {
            // Where a jump goes is no constant to Ghidra.
            const bool jumps = code >= CPUI_BRANCH && code <= CPUI_RETURN && code != CPUI_CALLOTHER;
            for (int4 i = 0; i < count && !jumps; ++i) {
                if (inputs[i].space == zero.space && inputs[i].offset >= zero.offset
                    && inputs[i].offset + inputs[i].size <= zero.offset + zero.size)
                    inputs[i] = VarnodeData{constants, 0, inputs[i].size};
            }
            next.dump(address, code, output, inputs, count);
        }
    };

    using Operations = std::vector<rampage::RawOperation>;

    // The operation that calls or branches; the end if none does.
    static Operations::iterator transfer(Operations &operations) {
        return std::find_if(operations.begin(), operations.end(), [](const rampage::RawOperation &operation) {
            return operation.code >= CPUI_BRANCH && operation.code <= CPUI_RETURN
                && operation.code != CPUI_CALLOTHER;
        });
    }

    // Where `if (__builtin_setjmp() != 0)` goes: behind all that is stored before the call, which holds after the
    // callee's longjmp too, but before the registers are loaded for it, which are not kept: Ghidra takes for arguments
    // what is loaded right before the call.
    ResumeEdge place(const Resume &resume) const {
        const auto stores = [&](Operations::iterator first, Operations::iterator last) {
            return std::any_of(first, last, [&](const rampage::RawOperation &operation) {
                return operation.code == CPUI_STORE
                    || (operation.hasOutput && operation.output.space == getDefaultDataSpace());
            });
        };
        ResumeEdge edge{resume.save, resume.target, false};
        try {
            for (uintb address = resume.save; address < resume.site;) {
                rampage::RawInstruction raw;
                address += uintb(Sleigh::oneInstruction(raw, Address(getDefaultCodeSpace(), address)));
                if (stores(raw.operations.begin(), raw.operations.end())) edge.address = address;
            }
            // What a delay slot stores holds in the callee. Without one the call itself may store: x86's does.
            const Address site(getDefaultCodeSpace(), resume.site);
            rampage::RawInstruction raw;
            if (Sleigh::oneInstruction(raw, site) != instructionLength(site)
                && stores(raw.operations.begin(), transfer(raw.operations)))
                edge = {resume.site, resume.target, true};
        } catch (const LowlevelError &) {  // Code that Ghidra does not decode
            edge.address = resume.site;
        }
        return edge;
    }

    // What the instruction at `address` does, with the calls replaced and the edge to where a setjmp resumes.
    int4 translate(PcodeEmit &emit, const Address &address) const {
        for (; !unplaced.empty(); unplaced.pop_back()) edges.push_back(place(unplaced.back()));
        const auto edge = std::find_if(edges.begin(), edges.end(), [&](const ResumeEdge &item) {
            return item.address == address.getOffset() && address.getSpace() == getDefaultCodeSpace();
        });
        if (edge == edges.end()) return replaceCalls(emit, address);
        rampage::RawInstruction raw;
        const int4 length = replaceCalls(raw, address);
        const auto site = edge->behindSlot ? transfer(raw.operations) : raw.operations.begin();
        for (auto operation = raw.operations.begin(); operation != raw.operations.end(); ++operation) {
            if (operation == site) resume(address, edge->target, emit);
            operation->emit(emit);
        }
        if (site == raw.operations.end()) resume(address, edge->target, emit);
        return length;
    }

    // Whether the instruction at `site` loads r2 from where the ABI keeps it, 24 (ELFv2) or 40 (ELFv1) bytes from the
    // stack pointer: the stub of the call before it stored it there.
    bool reloadsTable(uintb site) const {
        return matches(site, {0x18, 0x00, 0x41, 0xe8}) || matches(site, {0x28, 0x00, 0x41, 0xe8})
            || matches(site, {0xe8, 0x41, 0x00, 0x18}) || matches(site, {0xe8, 0x41, 0x00, 0x28});
    }

    int4 replaceCalls(PcodeEmit &emit, const Address &address) const {
        if (movesFloats) {
            MoveEmit moves(*this, emit);
            return replaceKnown(moves, address);
        }
        if (zeroRegister.space == nullptr) return replaceKnown(emit, address);
        ZeroEmit zeros(*this, emit);
        return replaceKnown(zeros, address);
    }

    int4 replaceKnown(PcodeEmit &emit, const Address &address) const {
        if (powerPC && address.getSpace() == getDefaultCodeSpace()) {
            const uint4 word = wordAt(address.getOffset());
            if (passesOverWord(word, address.getOffset())) {
                passOverWord(address, emit);
                return 4;
            }
            if (isel && selects(word)) {
                select(address, word, emit);
                return 4;
            }
        }
        if (tableRegister.space != nullptr && address.getSpace() == getDefaultCodeSpace()
            && reloadsTable(address.getOffset())) {
            const VarnodeData value{getConstantSpace(), table, tableRegister.size};
            VarnodeData loaded = tableRegister;
            emit.dump(address, CPUI_COPY, &loaded, const_cast<VarnodeData *>(&value), 1);
            return 4;
        }
        const StackProbe probe =
            address.getSpace() == getDefaultCodeSpace() ? stackProbe(address.getOffset()) : StackProbe();
        const bool none = !probe.found && !pcThunks && farJumps.empty() && switchHelpers.empty() && stubTargets.empty()
            && knownTargets.empty() && slotJumps.empty() && systemCalls.empty();
        if (none || address.getSpace() != getDefaultCodeSpace())
            return Sleigh::oneInstruction(emit, address);
        JumpEmit jumps(*this, emit, probe);
        if (sparc) {
            WindowEmit windows(decompiles, restored, jumps);
            return Sleigh::oneInstruction(windows, address);
        }
        return Sleigh::oneInstruction(jumps, address);
    }
};

// Where a function with this prototype returns its value; false where it returns none in one register.
bool resultStorage(const FuncProto &proto, VarnodeData &storage) {
    const ProtoParameter *output = proto.getOutput();
    if (output->getType()->getMetatype() == TYPE_VOID || output->isHiddenReturn()) return false;
    const Address &address = output->getAddress();
    if (address.isInvalid() || address.getSpace()->getType() != IPTR_PROCESSOR) return false;
    storage.space = address.getSpace();
    storage.offset = address.getOffset();
    storage.size = uint4(output->getSize());
    return true;
}

using rampage::FormatArgument;

// Mirrors RawBinaryArchitecture, but takes its bytes from a MemImage we own until init hands it over.
class MemArchitecture : public rampage::ExtendedArchitecture {
    MemImage *image;

    // Leaves out a warning about what is ordinary here.
    class Comments : public ghidra::CommentDatabaseInternal {
        const MemArchitecture &arch;

    public:
        explicit Comments(const MemArchitecture &architecture) : arch(architecture) {}
        bool addCommentNoDuplicate(uint4 type, const Address &function, const Address &address,
                                   const string &text) override {
            if (arch.plainReturnJumps && text.find("Treating indirect jump as return") != string::npos) return false;
            return CommentDatabaseInternal::addCommentNoDuplicate(type, function, address, text);
        }
    };

    bool neverReturns(const Address &address) const override {
        const std::vector<uintb> &calls = jumpSleigh().finalCalls;
        return std::binary_search(calls.begin(), calls.end(), address.getOffset());
    }

    Scope *buildDatabase(DocumentStorage &store) override {
        symboltab = new Database(this, true);
        Scope *global = new NamedGlobalScope(this);
        symboltab->attachScope(global, nullptr);
        return global;
    }

    Translate *buildTranslator(DocumentStorage &store) override {
        // restoreFromSpec owns this pointer until initialization assigns Architecture::translate.
        return new JumpSleigh(loader, context);
    }

    void buildCommentDB(DocumentStorage &store) override { commentdb = new Comments(*this); }

    void buildLoader(DocumentStorage &store) override {
        collectSpecFiles(*errorstream);
        loader = image;
    }
    void resolveArchitecture(void) override {
        archid = getTarget();
        size_t separator = archid.rfind(':');
        string languageId = archid.substr(0, separator);
        string compilerId = archid.substr(separator + 1);
        bool found = false;
        for (const LanguageDescription &language : getDescriptions()) {
            if (language.getId() != languageId) continue;
            for (int4 i = 0; i < language.numCompilers(); ++i) {
                if (language.getCompiler(i).getId() == compilerId) found = true;
            }
        }
        if (!found) throw LowlevelError("Unknown processor/compiler specification: " + archid);
        SleighArchitecture::resolveArchitecture();
    }
    void postSpecFile(void) override {
        Architecture::postSpecFile();
        image->attachToSpace(getDefaultCodeSpace());
        // `jalr` clears the lowest bit of the address it goes to, which RISC-V's compiler specifications do not say.
        if (archid.compare(0, 6, "RISCV:") == 0) {
            funcptr_align = 1;
            jumpSleigh().movesFloats = true;
        }
        jumpSleigh().powerPC = archid.compare(0, 8, "PowerPC:") == 0;
        jumpSleigh().isel = jumpSleigh().powerPC && archid.find(":A2ALT") == string::npos;
        jumpSleigh().sparc = archid.compare(0, 9, "sparc:BE:") == 0;
        if (jumpSleigh().sparc) {
            jumpSleigh().decompiles = translate->getRegister("DECOMPILE_MODE");
            jumpSleigh().restored = translate->getRegister("didrestore");
        }
        const bool x86 = archid.compare(0, 10, "x86:LE:32:") == 0;
        jumpSleigh().pcThunks = x86 || jumpSleigh().sparc;
        jumpSleigh().probes = x86 ? JumpSleigh::Probes::x86
            : archid.compare(0, 10, "x86:LE:64:") == 0 ? JumpSleigh::Probes::x64
            : archid.compare(0, 11, "AARCH64:LE:") == 0 ? JumpSleigh::Probes::arm64 : JumpSleigh::Probes::none;
        if (archid.compare(0, 5, "MIPS:") == 0) jumpSleigh().zeroRegister = translate->getRegister("zero");
        if (archid.compare(0, 8, "AARCH64:") == 0 && archid.substr(archid.rfind(':') + 1) == "apple") {
            for (const char *name : {"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"})
                formatRegisters.push_back(translate->getRegister(name));
        }
        const std::string compiler = archid.substr(archid.rfind(':') + 1);
        const auto passInSlots = [&](std::vector<const char *> names, uintb stackStart) {
            for (const char *name : names) argumentSlots.registers.push_back(translate->getRegister(name));
            argumentSlots.stack = getStackSpace();
            argumentSlots.stackStart = stackStart;
            argumentSlots.aligned = !names.empty();
        };
        if (archid.compare(0, 3, "ARM") == 0 && compiler != "apcs") passInSlots({"r0", "r1", "r2", "r3"}, 0);
        if ((archid.compare(0, 11, "MIPS:BE:32:") == 0 || archid.compare(0, 11, "MIPS:LE:32:") == 0)
            && compiler != "eabi") passInSlots({"a0", "a1", "a2", "a3"}, 16);
        if (archid.compare(0, 10, "x86:LE:32:") == 0) {
            passInSlots({}, 4);
            if (compiler == "gcc") longDoubleSize = 12;
        }
        if (archid == "PowerPC:BE:32:default:default") {
            passInSlots({"r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"}, 8);
            for (const char *name : {"f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"})
                argumentSlots.floats.push_back(translate->getRegister(name));
            longDoubleSize = 16;
        }
        const auto passByKind = [&](std::vector<const char *> names, const std::string &floats, uintb stackStart) {
            passInSlots(names, stackStart);
            for (char number = '0'; number < '8'; ++number)
                argumentSlots.floats.push_back(translate->getRegister(floats + number + (floats == "d" ? "" : "_Qa")));
            argumentSlots.size = 8;
            longDoubleSize = 16;
        };
        if (archid.compare(0, 10, "x86:LE:64:") == 0 && compiler == "gcc")
            passByKind({"RDI", "RSI", "RDX", "RCX", "R8", "R9"}, "XMM", 8);
        if (archid.compare(0, 11, "AARCH64:LE:") == 0 && compiler == "default")
            passByKind({"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"}, "d", 0);
        // Floats among the optional arguments are in core registers, in order with the others.
        const auto passWide = [&](std::vector<const char *> names, uintb stackStart) {
            passInSlots(names, stackStart);
            argumentSlots.aligned = false;
            argumentSlots.size = 8;
            longDoubleSize = 16;
        };
        const std::vector<const char *> eight = {"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"};
        if (archid.compare(0, 11, "RISCV:LE:64") == 0) passWide(eight, 0);
        if (archid.compare(0, 11, "RISCV:LE:32") == 0) {
            passInSlots(eight, 0);
            longDoubleSize = 16;
        }
        if (archid == "MIPS:BE:64:default:default" || archid == "MIPS:LE:64:default:default")
            passWide({"a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"}, 0);
        if (archid == "PowerPC:LE:64:A2ALT:default" || archid == "PowerPC:BE:64:default:default")
            passWide({"r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"}, archid[8] == 'L' ? 96 : 112);
        if (archid.compare(0, 9, "sparc:BE:") == 0) {
            const bool wide = archid.compare(9, 3, "64:") == 0;
            const std::vector<const char *> names = {"o0", "o1", "o2", "o3", "o4", "o5"};
            if (wide) passWide(names, 2047 + 176);  // Behind the stack's bias, a window and the registers' own slots
            else passInSlots(names, 92);
            argumentSlots.aligned = false;
        }
        if (archid.compare(0, 9, "68000:BE:") == 0) {
            passInSlots({}, 4);
            longDoubleSize = 12;
        }
    }

public:
    MemArchitecture(const string &target, MemImage *img, ostream *estream)
        : ExtendedArchitecture("memory", target, estream), image(img) {}

    const string &selectedLanguage() const { return archid; }

    void resetTranslationCache() {
        const_cast<Sleigh *>(static_cast<const Sleigh *>(translate))->clearCache();
    }

    bool mapped(uintb address) const { return image->mapped(address); }
    bool dataRange(uintb address, uintb size) const {
        return image->dataRange(Address(getDefaultDataSpace(), address), size);
    }
    bool backedCode(uintb address) const { return image->backedCode(address); }

    // Names of globals whose address the program's code makes.
    std::map<uintb, std::string> addressedNames;
    const std::string *addressedName(uintb value) const override {
        auto found = addressedNames.find(value);
        return found == addressedNames.end() ? nullptr : &found->second;
    }

    // Constants from this value up that a derived integer parameter takes as a string's address (see
    // integerPointerArgument); none until known strings say otherwise.
    bool stringIntegers = false;
    uintb stringIntegerFloor = 0;
    // Whether the prototype of the function at an entry was derived from its own use (callee inference), not set.
    std::function<bool(uintb)> derivedPrototype;

    // Only a prototype callee inference derived types a parameter as an integer from the callee's own arithmetic on
    // it, which a string's address passes through as well; a prototype the analyst or a library gave is kept. And
    // only where the image's constants may be addresses: in one based at zero a small integer can equal a string.
    bool integerPointerArgument(const Address &callee, uintb value) const override {
        if (!stringIntegers || value < stringIntegerFloor || callee.isInvalid() || !derivedPrototype) return false;
        return derivedPrototype(callee.getOffset());
    }

    bool derivedCalleePrototype(const Address &callee) const override {
        return !callee.isInvalid() && derivedPrototype && derivedPrototype(callee.getOffset());
    }

    // Registers a callee's own code reads as parameters that calls in the function being decompiled leave out (see
    // missingArguments), by callee entry; and by call, what it passes with them (callArguments). Empty but for the pass
    // that adds them, and seen by the function itself only.
    std::map<uintb, std::vector<rampage::ConsumedArgument>> consumed;
    std::map<Address, std::vector<rampage::ConsumedArgument>> consumedAt;
    bool consumedWanted = false;
    const std::vector<rampage::ConsumedArgument> *consumedArguments(const Address &site) const override {
        if (!consumedWanted) return nullptr;
        auto found = consumedAt.find(site);
        return found == consumedAt.end() ? nullptr : &found->second;
    }

    std::function<bool(const ghidra::FuncCallSpecs &, const ghidra::ParamTrial &)> passesOnStack;
    bool allowsStackArgument(const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) const override {
        return !consumedWanted || !passesOnStack || passesOnStack(call, trial);
    }

    std::function<bool(const ghidra::FuncCallSpecs &, const ghidra::ParamTrial &)> calleeReadsStack;
    bool readsStackArgument(const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) const override {
        return consumedWanted && calleeReadsStack && calleeReadsStack(call, trial);
    }

    std::function<void(const ghidra::FuncCallSpecs &, std::vector<std::string> &, std::vector<std::string> &)>
        commentArguments;
    void argumentComments(const ghidra::FuncCallSpecs &call, std::vector<std::string> &before,
                          std::vector<std::string> &after) const override {
        if (consumedWanted && commentArguments) commentArguments(call, before, after);
    }

    // open's flags with which it takes a mode, where the system the image is for is known, else 0.
    uintb modeFlags = 0;
    // Functions with the C library's prototype for their name, not one somebody gave.
    std::set<Address> runtimePrototypes;
    bool systemCall(const Address &site) const override {
        return jumpSleigh().systemCalls.count(site.getOffset()) != 0;
    }
    bool libraryPrototype(const Address &callee) const override { return runtimePrototypes.count(callee) != 0; }
    int4 optionalArguments(const ghidra::FuncCallSpecs &call, ghidra::ParamActive &active) const override;
    bool formatArguments(const ghidra::FuncCallSpecs &call, const Varnode *format,
                         std::vector<FormatArgument> &asked) const override;
    bool readFormat(uintb address, bool scans, std::vector<FormatArgument> &asked) const;
    int4 longDoubleSize = 8;  // As an argument
    bool addressValue(const Varnode *vn, uintb &value, int4 depth = 0) const;

    // Where the default convention returns a value one register holds.
    std::vector<VarnodeData> resultRegisters;
    bool isResultRegister(const Address &loc, int4 size) const override {
        return std::any_of(resultRegisters.begin(), resultRegisters.end(), [&](const VarnodeData &result) {
            return result.space == loc.getSpace()
                && (result.offset == loc.getOffset()
                    || (loc.getOffset() > result.offset
                        && loc.getOffset() + uintb(size) <= result.offset + result.size));
        });
    }

    // The registers callers read a function's result from after the call, by entry, for the function asked for only:
    // what an analysis of another function on its behalf finds never depends on which functions were asked for.
    std::map<uintb, std::vector<VarnodeData>> results;
    uintb resultEntry = 0;
    bool resultWanted = false;
    const std::vector<VarnodeData> &callersResults(const Address &entry) const override {
        static const std::vector<VarnodeData> none;
        if (!resultWanted || entry.getOffset() != resultEntry) return none;
        auto found = results.find(resultEntry);
        return found == results.end() ? none : found->second;
    }

    // The registers every known caller leaves unread after the call, by entry; likewise for that function only.
    std::map<uintb, std::vector<VarnodeData>> ignored;
    bool callersIgnoreResult(const Address &entry, const Address &loc, int4 size) const override {
        if (!resultWanted || entry.getOffset() != resultEntry) return false;
        auto found = ignored.find(resultEntry);
        if (found == ignored.end()) return false;
        return std::any_of(found->second.begin(), found->second.end(), [&](const VarnodeData &result) {
            return result.space == loc.getSpace() && loc.getOffset() >= result.offset
                && loc.getOffset() + size <= result.offset + result.size;
        });
    }

    // The functions that leave no wider value than its own in their first float register, among the one asked for and
    // those it calls (oneFloatResults).
    std::set<uintb> oneFloatResult;
    bool returnsOneFloatRegister(const Address &entry) const override {
        return resultWanted && oneFloatResult.count(entry.getOffset()) != 0;
    }

    // The doubles that the function being decompiled and those it calls take in pairs of float registers, by entry
    // (doublesTaken).
    std::map<uintb, std::set<std::pair<const AddrSpace *, uintb>>> doubleInputs;
    std::vector<Address> readsDoubles(const Address &entry) const override {
        std::vector<Address> doubles;
        auto found = doubleInputs.find(entry.getOffset());
        if (found == doubleInputs.end()) return doubles;
        for (const auto &storage : found->second)
            doubles.emplace_back(const_cast<AddrSpace *>(storage.first), storage.second);
        return doubles;
    }

    // Entries of functions a jump from another function calls (rampage_decomp_called_functions), in order.
    std::vector<uintb> calledFunctions;
    bool jumpCallsFunction(const Address &entry) const override {
        return entry.getSpace() == getDefaultCodeSpace()
            && std::binary_search(calledFunctions.begin(), calledFunctions.end(), entry.getOffset());
    }

    // Entries certain to start a function of their own (rampage_decomp_separate_functions), in order.
    std::vector<uintb> separateFunctions;
    bool startsSeparateFunction(const Address &entry) const override {
        return entry.getSpace() == getDefaultCodeSpace()
            && std::binary_search(separateFunctions.begin(), separateFunctions.end(), entry.getOffset());
    }

    // Whether a jump to the return address is an ordinary return.
    bool plainReturnJumps = false;

    rampage::FlowWalk *&flowWalk() const override { return jumpSleigh().walk; }
    JumpSleigh &jumpSleigh() const { return *const_cast<JumpSleigh *>(static_cast<const JumpSleigh *>(translate)); }

    // As rampage names a function without a name everywhere.
    void nameFunction(const Address &addr, string &name) const override {
        std::ostringstream text;
        text << "sub_" << std::hex << addr.getOffset();
        name = text.str();
    }

    bool jumpsCallFunctions() const override {
        const AddrSpace *stack = getStackSpace();
        return !calledFunctions.empty() && stack != nullptr && stack->numSpacebase() == 1;
    }

    // Where the functions the one at `jumpResultsWanted` calls by a jump return their values (ownResult), by entry. For
    // that function only: a derivation of another one's parameters never depends on which results were asked for.
    // Those of functions its indirect jumps were found to go to are added as the analysis finds them, where given.
    mutable std::map<uintb, VarnodeData> jumpResults;
    uintb jumpResultsWanted = ~uintb(0);
    const VarnodeData *jumpResult(const Address &caller, const Address &entry) const override {
        if (caller.getOffset() != jumpResultsWanted) return nullptr;
        auto found = jumpResults.find(entry.getOffset());
        if (found != jumpResults.end()) return &found->second;
        const auto resolved = resolvedJumps.find(caller);
        if (resolved == resolvedJumps.end()
            || std::none_of(resolved->second.begin(), resolved->second.end(),
                            [&](const auto &jump) { return jump.second == entry; })) return nullptr;
        const Funcdata *function = symboltab->getGlobalScope()->queryFunction(entry);
        VarnodeData storage;
        if (function == nullptr || function->getFuncProto().isNoReturn() || !function->getFuncProto().isOutputLocked()
            || derivedCalleePrototype(entry) || !resultStorage(function->getFuncProto(), storage)) return nullptr;
        return &jumpResults.emplace(entry.getOffset(), storage).first->second;
    }

    // Until buildLoader hands the image to `loader` (which the base destructor frees), we still own it. This
    // keeps ownership correct when init fails partway, so the error path neither leaks nor double-frees.
    ~MemArchitecture() override {
        delete translate;
        translate = nullptr;
        if (loader != image) delete image;
    }
};

// One vftable: its slots, the complete class (by type descriptor) and the vfptr's offset in it.
struct VirtualTable {
    uintb address;
    uintb complete;
    intb offset;
    std::vector<uintb> slots;
    bool truncated;
};

enum class Derivation { Locked, Underivable, Limited };

// Bytes of the calling convention's argument registers, by index in Handle::argumentBytes.
using ArgumentBytes = std::bitset<512>;

// What one function's raw p-code says, read once from a scratch copy of its flow (flowFacts): whether anything it
// does is hidden from its own p-code (an indirect call or jump, a supervisor call, a call outside the code space,
// bad or unimplemented code), whether its flow runs into another function (a tail call or fall-through), the
// processor registers it writes itself, and its direct call targets in address order.
// Stands for a call target that is not known.
constexpr uintb noCallee = ~uintb(0);

// What a call passes as an argument, as far as two decompilations of the same call can be compared by it.
struct ArgumentValue {
    enum class Kind : uint8_t { Computed, Constant, Input } kind = Kind::Computed;
    const AddrSpace *space = nullptr;
    uintb offset = 0;  // the constant's value, or where the input is
    bool held = false;  // on the stack since before an earlier call

    bool operator==(const ArgumentValue &other) const {
        return kind == other.kind && space == other.space && offset == other.offset;
    }
};

// One call of a decompiled function: where its arguments are held, those whose value is no parameter or value the
// function computes but what an earlier call or the entry left there (`extraout_r1`, `in_d0`), and whether its result
// is used.
struct CallRecord {
    uintb target = 0;
    std::vector<VarnodeData> arguments;
    std::vector<bool> leftover;
    std::vector<ArgumentValue> values;
    bool resultUsed = false;
};

// `Fail` stands for a second pass that fails after its work is done, `Break` for one that leaves the engine unusable;
// both are for tests.
enum class ArgumentSearch : uint8_t { Skipped, On, Fail, Break };

struct FlowFacts {
    bool unknown = false;
    bool foreign = false;
    std::vector<VarnodeData> own;
    std::vector<uintb> calls;
    // Functions it enters by a jump, which its flow follows.
    std::vector<uintb> tails;
    // Those of `calls` it calls by a jump, so that their results are its own (Architecture::jumpCallsFunction).
    std::vector<uintb> jumped;
    // `calls` and `tails` without repeats or calls to itself.
    std::vector<uintb> callees;
    // Bytes of argument registers (Handle::argumentBytes) an instruction reads on some path from the entry before
    // anything writes them and before any call, those that may be a variadic function's unnamed ones left out
    // (argumentFlow); and for each direct call, those no path has written when it is reached.
    ArgumentBytes reads;
    std::map<uintb, ArgumentBytes> passed;
    // Bytes some path never reads: those a direct call is reached with (they are read if its target reads them), and
    // under `noCallee` those written, or held to the function's end or to a call of unknown target.
    std::map<uintb, ArgumentBytes> unread;
    // Bytes a call of unknown target is reached with, untouched.
    ArgumentBytes offered;
    // Pairs of float argument registers it reads as one (a double).
    std::set<std::pair<const AddrSpace *, uintb>> wide;
    // An instruction writes the first two float argument registers, where a double is returned.
    bool writesPair = false;
    size_t operations = 0;
    // Undecodable or unimplemented code: `reads` and `passed` say nothing. Of a function too large to follow
    // (flowOperations), `reads` has every byte: it may read any.
    bool undecoded = true;
};

// The arguments a format string asks for, where pointers and `long` have `word` bytes; false where it is
// none.
bool parseFormat(const std::string &text, int4 word, int4 longDouble, std::vector<FormatArgument> &asked) {
    bool found = false;
    for (size_t at = 0; (at = text.find('%', at)) != std::string::npos; ++at) {
        found = true;
        const auto skip = [&](const char *set) {
            const size_t end = text.find_first_not_of(set, at + 1);
            const size_t first = at + 1;
            at = (end == std::string::npos ? text.size() : end) - 1;
            return text.substr(first, at + 1 - first);
        };
        const auto width = [&]() {  // `*` is an int of its own
            if (skip("*0123456789").find('*') != std::string::npos) asked.push_back({4, false});
        };
        skip("-+ #0'");
        width();
        if (at + 1 < text.size() && text[at + 1] == '.') {
            at += 1;
            width();
        }
        const std::string length = skip("hlLqjzt");
        at += 1;
        if (at >= text.size()) return false;
        if (text[at] == '%' || text[at] == 'm') continue;
        if (std::strchr("diouxXDOUeEfFgGaAcCsSpn@", text[at]) == nullptr) return false;
        if (std::strchr("eEfFgGaA", text[at]) != nullptr) asked.push_back({length == "L" ? longDouble : 8, true});
        else if (std::strchr("diouxXc", text[at]) == nullptr) asked.push_back({word, false});
        else if (length.empty() || length[0] == 'h') asked.push_back({4, false});
        else asked.push_back({length == "ll" || std::strchr("Lqj", length[0]) != nullptr ? 8 : word, false});
    }
    return found;
}

// The same for one that `scanf` reads by.
bool parseScan(const std::string &text, int4 word, std::vector<FormatArgument> &asked) {
    bool found = false;
    for (size_t at = 0; (at = text.find('%', at)) != std::string::npos; ++at) {
        found = true;
        at = text.find_first_not_of("0123456789", at + 1);
        const bool skipped = at != std::string::npos && text[at] == '*';
        if (skipped) at += 1;
        at = text.find_first_not_of("0123456789hlLqjzt", at);
        if (at == std::string::npos) return false;
        if (text[at] == '%') continue;
        if (std::strchr("diouxXDOUeEfFgGaAcCsSpn[", text[at]) == nullptr) return false;
        if (text[at] == '[') {  // `[^]a]`: the first `]` may be one of the set
            at = text.find_first_not_of('^', at + 1);
            at = at == std::string::npos ? at : text.find(']', at + 1);
            if (at == std::string::npos) return false;
        }
        if (!skipped) asked.push_back({word, false});
    }
    return found;
}

bool MemArchitecture::readFormat(uintb address, bool scans, std::vector<FormatArgument> &asked) const {
    std::string text;
    const int4 word = int4(getDefaultDataSpace()->getAddrSize());
    try {
        for (Address at(getDefaultDataSpace(), address); text.size() < 4096; at = at + 1) {
            if ((symboltab->getProperty(at) & Varnode::readonly) == 0) return false;
            uint1 byte = 0;
            loader->loadFill(&byte, 1, at);
            if (byte == 0)
                return scans ? parseScan(text, word, asked) : parseFormat(text, word, longDoubleSize, asked);
            text += char(byte);
        }
    } catch (const LowlevelError &) {  // Not mapped
    }
    return false;
}

// The address `vn` holds, where position-independent code makes it from what the image holds and Ghidra has not worked it
// out yet when a call's arguments are decided on: `add r1, pc, r1`, or an entry of the offset table plus a number.
bool MemArchitecture::addressValue(const Varnode *vn, uintb &value, int4 depth) const {
    const int4 size = vn->getSize();
    const auto read = [&](const Address &at) {
        uint1 bytes[sizeof(uintb)];
        if (size > int4(sizeof(bytes))) return false;
        try {
            loader->loadFill(bytes, size, at);
        } catch (const LowlevelError &) {
            return false;
        }
        value = 0;
        for (int4 i = 0; i < size; ++i) value = value << 8 | bytes[at.isBigEndian() ? i : size - 1 - i];
        return true;
    };
    if (vn->isConstant()) {
        value = vn->getOffset();
        return true;
    }
    if (depth > 8) return false;
    if (globalPointerRegister.space != nullptr && rampage::mayBeGlobalPointer(vn, globalPointer)) {
        value = globalPointer;
        return true;
    }
    if (!vn->isWritten()) return vn->isReadOnly() && read(vn->getAddr());
    const PcodeOp *def = vn->getDef();
    uintb other = 0;
    switch (def->code()) {
        case CPUI_COPY:
            return addressValue(def->getIn(0), value, depth + 1);
        case CPUI_INT_ADD:
            if (!addressValue(def->getIn(0), other, depth + 1) || !addressValue(def->getIn(1), value, depth + 1))
                return false;
            value = (value + other) & calc_mask(size);
            return true;
        case CPUI_LOAD: {
            if (!addressValue(def->getIn(1), other, depth + 1)) return false;
            const Address at(def->getIn(0)->getSpaceFromConst(), other);
            // The loader fills in the offset table, which the program does not write.
            const bool table = globalPointerRegister.space != nullptr && other + 0x8000 - globalPointer < 0x10000;
            return (table || (symboltab->getProperty(at) & Varnode::readonly) != 0) && read(at);
        }
        default:
            return false;
    }
}

bool MemArchitecture::formatArguments(const ghidra::FuncCallSpecs &call, const Varnode *format,
                                      std::vector<FormatArgument> &asked) const {
    // Those that read by a format string take pointers, and none for what `*` says to skip.
    const bool scans = call.getName().find("scanf") != std::string::npos;
    // Those that translate a format string take nothing else.
    if (call.getName().find("gettext") != std::string::npos) return false;
    // `n == 1 ? "%s file" : "%s files"`: all have to ask for the same.
    std::set<const Varnode *> visited{format};
    std::vector<const Varnode *> pending{format};
    bool first = true;
    while (!pending.empty()) {
        const Varnode *value = pending.back();
        pending.pop_back();
        if (visited.size() > 16) return false;
        uintb address = 0;
        if (addressValue(value, address)) {
            std::vector<FormatArgument> found;
            if (!readFormat(address, scans, found) || (!first && found != asked)) return false;
            asked = found;
            first = false;
            continue;
        }
        if (!value->isWritten()) return false;
        const PcodeOp *def = value->getDef();
        if (def->code() != CPUI_COPY && def->code() != CPUI_MULTIEQUAL) return false;
        for (int4 i = 0; i < def->numInput(); ++i)
            if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
    }
    return !first;
}

int4 MemArchitecture::optionalArguments(const ghidra::FuncCallSpecs &call, ghidra::ParamActive &active) const {
    // C library functions declared variadic for one argument, by their fixed ones.
    static const std::map<std::string, int4> known = {{"open", 2},  {"open64", 2},  {"openat", 3}, {"openat64", 3},
                                                      {"fcntl", 2}, {"fcntl64", 2}, {"ioctl", 2}};
    // `_open` (Mach-O), `open@plt`.
    if (call.getFuncdata() == nullptr || runtimePrototypes.count(call.getFuncdata()->getAddress()) == 0) return -1;
    std::string name = call.getName();
    name = name.substr(0, name.find('@'));
    name.erase(0, name.find_first_not_of('_'));
    auto found = known.find(name);
    if (found == known.end() || call.numParams() != found->second) return -1;
    if (modeFlags == 0 || name.compare(0, 4, "open") != 0) return 1;
    for (int4 i = 0; i < active.getNumTrials(); ++i) {
        if (active.getTrial(i).getAddress() != call.getParam(found->second - 1)->getAddress()) continue;
        const Varnode *flags = call.getOp()->getIn(active.getTrial(i).getSlot());
        for (int4 depth = 0; depth < 8 && flags->isWritten() && flags->getDef()->code() == CPUI_COPY; ++depth)
            flags = flags->getDef()->getIn(0);
        if (flags->isConstant() && (flags->getOffset() & modeFlags) == 0) return 0;
    }
    return 1;
}

struct Handle {
    MemArchitecture *arch = nullptr;
    rampage::TokenEmitter *emitter = nullptr;
    std::string error;
    uintb nextExternal = 0;
    std::map<uintb, ExternRefSymbol *> imports;
    std::map<uintb, uintb> externalSlots;
    // How the image calls the system, the functions of these calls, which lie nowhere, and their models by the arguments
    // they have at most and whether the number is one.
    std::unique_ptr<rampage::SystemCallRegisters> systemCallRegisters;
    std::set<uintb> systemCallEntries;
    std::map<std::pair<uint32_t, bool>, ProtoModel *> systemCallModels;
    std::vector<rampage::Token> tokens;
    std::string results;
    std::string typeResult;
    std::map<Datatype *, int4> typePacking;
    std::map<uintb, std::vector<rampage::LocalOverride>> localOverrides;
    std::map<uintb, std::vector<rampage::TypeHint>> typeHints;
    std::map<uintb, rampage::CalleeTypeShape> calleeTypeShapes;
    // Callee register effects: the registers each function (with its callees) may write, once derived.
    bool inferCalleeEffects = false;
    std::map<uintb, std::vector<VarnodeData>> calleeWrites;
    std::set<uintb> unknownWrites;
    std::set<uintb> limitedWrites;
    std::set<uintb> effectsApplied;
    std::map<uintb, std::vector<EffectRecord>> effectOverrides;
    std::map<uintb, FlowFacts> flowFacts;
    // The doubles each function takes, by entry and how many more functions were looked at (doublesTaken).
    std::map<std::pair<uintb, int4>, std::set<std::pair<const AddrSpace *, uintb>>> doublesTaken;
    // Every byte of the default convention's argument registers, and the parameters each function was found to read
    // (consumedParameters).
    std::map<std::pair<AddrSpace *, uintb>, size_t> argumentBytes;
    std::map<uintb, std::vector<VarnodeData>> consumedParameters;
    // Where those functions return a value, for those that do, as their own decompilation shows (ownResult).
    std::map<uintb, VarnodeData> ownResults;
    // The parameters on the stack those functions read, likewise, and whether they do on every path.
    std::map<uintb, std::vector<std::pair<VarnodeData, bool>>> consumedStack;
    // Those of them the search under way asked for (consumedThrough): what others left there must not change it.
    std::set<uintb> consumedAsked;
    // The convention's argument registers in the order it fills them, integer ones and float ones, and the size a
    // variadic function saves a float one in.
    std::vector<ArgumentBytes> argumentOrder[2];
    std::vector<std::pair<const AddrSpace *, uintb>> floatStorage;  // Of the float ones
    // The same registers of both kinds in the order a call lists its arguments; empty where one takes another's place
    // (Windows x64).
    std::vector<std::pair<ArgumentBytes, std::string>> argumentList;
    // The calls of the first decompilation while the second one is under way (addMissingArguments).
    std::map<uintb, CallRecord> firstCalls;
    // While arguments are looked for: whether Ghidra restarted the first decompilation. Its second turn knew the globals
    // the first one found (`&uRam20000000`), so one with the arguments that needs no restart gets a second turn too.
    bool firstRestarted = false;
    int4 floatRegisterSize = 16;
    // Whether a variadic function saves every register after its named parameters, however few it reads.
    bool savesAllArguments = false;
    // What the last top-level decompilation's calls show (CallRecord), by call address.
    std::map<uintb, CallRecord> calls;
    ArgumentBytes parameters;  // the function's own
    // Those the arguments the first decompilation did not have are made from.
    ArgumentBytes addedSources;
    // How far missing arguments are looked for (rampage_decomp_argument_search), and until when at the latest.
    ArgumentSearch argumentSearch = ArgumentSearch::On;
    std::chrono::steady_clock::time_point argumentDeadline = std::chrono::steady_clock::time_point::max();
    // Direct jumps that are calls to another function whose code is not in the image (a relocatable object's
    // externs): each becomes a call followed by a return, rather than flow into the target.
    std::set<uintb> tailCalls;
    // Callee prototypes: committed from each callee's own decompilation, bottom-up, before its callers'.
    bool deriveCalleePrototypes = false;
    bool parameterEvidence = false;
    // Each rampage_decomp_function call may run this long (0: unbounded), its evidence-free retry included.
    uint64_t timeLimitMs = 0;
    // Parameters recover_classes grouped into classes (rampage::classParameterType).
    rampage::ClassParameters classParameters;
    std::set<uintb> underivablePrototypes;
    // Each derived function's prototype as it was before the lock, to put back between top-level decompilations.
    std::map<uintb, std::unique_ptr<FuncProto>> derivedRestore;
    // Without vftables, every verdict above and below depends only on the function it is about (see
    // `deriveLocked`), so they are kept for the engine's life: each derived function's verdict and its lock, and
    // the derived locks set aside while a function is decompiled (applyView).
    std::map<uintb, Derivation> derivations;
    std::map<uintb, PrototypePieces> derivedPieces;
    std::set<uintb> aside;
    // Functions whose analysis is kept after their decompilation, until forgetDiscovered clears it.
    std::set<uintb> analysed;
    // Functions registered only to decompile an address that was not a function (dropTemporaryFunctions).
    std::set<uintb> temporaryFunctions;
    // MSVC vftables (see `rampage_decomp_virtual_table`), indexed for virtual call resolution.
    std::vector<VirtualTable> vtables;
    std::map<uintb, std::vector<size_t>> vtablesByMember;
    std::map<std::pair<uintb, intb>, size_t> vtablesBySubobject;
    std::map<std::string, std::vector<size_t>> vtablesByType;
    std::map<uintb, std::string> virtualNames;
    // Functions whose call-site overrides and comments the virtual call pass set, cleared before the next one.
    std::set<uintb> virtualTouched;
    // Register values at every function's entry (see `rampage_decomp_entry_registers`): a register holding the
    // entry's own address (MIPS PIC `t9`); the one holding a constant (MIPS `gp`) is the architecture's
    // `globalPointerRegister`. An empty name tracks nothing.
    std::string entryAddressRegister;
    // The constant a register holds at these entries alone, in order (see `rampage_decomp_stub_register`).
    TrackedContext stubRegister;
    std::vector<uintb> stubEntries;
    bool preparingTypeHintContext = false;
    bool poisoned = false;
    bool fallbackError = false;
    bool unsafeCleanup = false;
};

// Fixed flat records shared with layout.rs, not a serialization of Ghidra's type graph.
constexpr size_t layoutMaxFields = 128;
constexpr size_t layoutMaxName = 128;
constexpr size_t layoutMaxText = 32768;
constexpr uint32_t layoutMaxSize = 1048576;

struct LayoutScalar {
    uint8_t name[layoutMaxName + 1];
    uint32_t kind;
    uint32_t size;
    uint32_t alignment;
};

struct LayoutField {
    uint8_t name[layoutMaxName + 1];
    uint8_t typeName[layoutMaxName + 1];
    uint32_t offset;
    uint32_t size;
    uint32_t alignment;
    uint32_t pointer;
    LayoutScalar scalar;
};

struct PlainLayout {
    uint8_t name[layoutMaxName + 1];
    uint32_t size;
    uint32_t alignment;
    uint32_t pointerSize;
    uint32_t intSize;
    uint32_t longSize;
    uint32_t scalarAlignments[4];
    uint32_t count;
    LayoutField fields[layoutMaxFields];
};

bool layoutIdentifier(const char *name, size_t length, bool empty = false) {
    if (length == 0) return empty;
    if (length > layoutMaxName) return false;
    auto letter = [](unsigned char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'; };
    if (!letter(name[0])) return false;
    for (size_t i = 1; i < length; ++i) {
        unsigned char ch = name[i];
        if (!letter(ch) && !(ch >= '0' && ch <= '9')) return false;
    }
    return true;
}

void layoutName(uint8_t *output, const string &name, size_t &budget, bool empty = false) {
    if (!layoutIdentifier(name.data(), name.size(), empty))
        throw LowlevelError("Plain-struct layout has an invalid or over-budget name");
    if (name.size() > layoutMaxText - budget)
        throw LowlevelError("Plain-struct layout cumulative name/type byte limit exceeded");
    budget += name.size();
    memcpy(output, name.data(), name.size());
    output[name.size()] = 0;
}

bool layoutAlignment(int4 alignment) {
    return alignment > 0 && alignment <= 8 && (alignment & (alignment - 1)) == 0;
}

void inspectLayoutScalar(Datatype *type, LayoutScalar &output, size_t &budget, bool allowVoid) {
    if (type == nullptr || type->isIncomplete() || type->hasBitfields() || type->hasWarning()
        || type->isEnumType() || type->hasStripped() || type->numDepend() != 0)
        throw LowlevelError("Plain-struct layout requires complete plain scalar leaves");
    int4 size = type->getSize();
    int4 alignment = type->getAlignment();
    if (!layoutAlignment(alignment) || size < 0)
        throw LowlevelError("Plain-struct layout has invalid scalar size/alignment");
    switch (type->getMetatype()) {
    case TYPE_VOID:
        if (!allowVoid || size != 0 || alignment != 1)
            throw LowlevelError("Plain-struct layout does not permit a void field");
        output.kind = 0;
        break;
    case TYPE_INT:
    case TYPE_UINT:
        if (size != 1 && size != 2 && size != 4 && size != 8)
            throw LowlevelError("Plain-struct layout has an unsupported integer width");
        if (type->isASCII()) {
            if (size != 1) throw LowlevelError("Plain-struct layout has an unsupported character width");
            output.kind = type->getMetatype() == TYPE_INT ? 3 : 4;
        } else {
            if (type->isCharPrint()) throw LowlevelError("Plain-struct layout does not support wide/opaque characters");
            output.kind = type->getMetatype() == TYPE_INT ? 1 : 2;
        }
        break;
    case TYPE_FLOAT:
        if (size != 4 && size != 8) throw LowlevelError("Plain-struct layout has an unsupported float width");
        output.kind = 5;
        break;
    case TYPE_BOOL:
        if (size != 1) throw LowlevelError("Plain-struct layout has an unsupported boolean width");
        output.kind = 6;
        break;
    default:
        throw LowlevelError("Plain-struct layout does not support aggregate/array/code/pointer/unknown leaves");
    }
    if (size != 0 && (alignment > size || type->getAlignSize() != size))
        throw LowlevelError("Plain-struct layout has an unsupported padded scalar");
    layoutName(output.name, type->getName(), budget);
    output.size = size;
    output.alignment = alignment;
}

PlainLayout inspectPlainLayout(MemArchitecture *arch, const string &name) {
    TypeFactory *types = arch->types;
    AddrSpace *space = arch->getDefaultDataSpace();
    if (space->isBigEndian() || space->getWordSize() != 1 || space->getAddrSize() != 8
        || types->getSizeOfPointer() != 8 || types->getSizeOfInt() != 4
        || types->getSizeOfLong() != 8 || types->getSizeOfChar() != 1)
        throw LowlevelError("Plain-struct layout requires x86-64 little-endian LP64 byte-addressed organization");
    Datatype *type = types->findByName(name);
    if (type == nullptr || type->getMetatype() != TYPE_STRUCT || type->isIncomplete()
        || type->hasWarning() || type->hasBitfields() || type->getSize() <= 0
        || type->getSize() > layoutMaxSize || !layoutAlignment(type->getAlignment())
        || type->getAlignSize() != type->getSize())
        throw LowlevelError("Plain-struct layout requires a complete bounded struct without bitfields");
    TypeStruct *structure = static_cast<TypeStruct *>(type);
    size_t count = size_t(structure->endField() - structure->beginField());
    if (count == 0 || count > layoutMaxFields || structure->numBitFields() != 0)
        throw LowlevelError("Plain-struct layout field count/bitfield limit exceeded");
    PlainLayout result = {};
    size_t budget = 0;
    layoutName(result.name, type->getName(), budget);
    result.size = type->getSize();
    result.alignment = type->getAlignment();
    result.pointerSize = types->getSizeOfPointer();
    result.intSize = types->getSizeOfInt();
    result.longSize = types->getSizeOfLong();
    for (size_t i = 0; i < 4; ++i) {
        int4 alignment = types->getAlignment(uint4(1) << i);
        if (!layoutAlignment(alignment)) throw LowlevelError("Plain-struct layout has unsupported native alignments");
        result.scalarAlignments[i] = alignment;
    }
    uint32_t previousEnd = 0;
    for (auto field = structure->beginField(); field != structure->endField(); ++field) {
        LayoutField &output = result.fields[result.count];
        Datatype *leaf = field->type;
        if (leaf == nullptr || leaf->isIncomplete() || leaf->hasBitfields() || leaf->hasWarning()
            || leaf->getSize() <= 0 || leaf->getSize() > layoutMaxSize
            || !layoutAlignment(leaf->getAlignment()) || field->offset < 0)
            throw LowlevelError("Plain-struct layout has an invalid field type/offset/size");
        output.offset = field->offset;
        output.size = leaf->getSize();
        output.alignment = leaf->getAlignment();
        if (output.offset < previousEnd || output.offset > result.size
            || output.size > result.size - output.offset || output.offset % output.alignment != 0
            || output.alignment > result.alignment)
            throw LowlevelError("Plain-struct layout field overlaps or exceeds its struct/alignment");
        previousEnd = output.offset + output.size;
        layoutName(output.name, field->name, budget);
        for (uint32_t i = 0; i < result.count; ++i) {
            if (strcmp(reinterpret_cast<const char *>(output.name),
                       reinterpret_cast<const char *>(result.fields[i].name)) == 0)
                throw LowlevelError("Plain-struct layout has duplicate field names");
        }
        if (leaf->getMetatype() == TYPE_PTR) {
            TypePointer *pointer = static_cast<TypePointer *>(leaf);
            if (pointer->getWordSize() != 1 || pointer->getSpace() != nullptr || leaf->isPointerRel()
                || leaf->isPointerToArray() || leaf->hasStripped() || output.size != result.pointerSize
                || leaf->getAlignSize() != leaf->getSize())
                throw LowlevelError("Plain-struct layout requires a native-width ordinary pointer");
            output.pointer = 1;
            layoutName(output.typeName, leaf->getName(), budget, true);
            inspectLayoutScalar(pointer->getPtrTo(), output.scalar, budget, true);
        } else {
            inspectLayoutScalar(leaf, output.scalar, budget, false);
        }
        ++result.count;
    }
    return result;
}

const char *handleError(const Handle *handle) noexcept {
    if (handle->fallbackError) return "Native decompiler failed; handle is unavailable";
    return handle->error.empty() ? nullptr : handle->error.c_str();
}

const char *setError(Handle *handle, const char *message, bool poison = false) noexcept {
    handle->poisoned |= poison;
    handle->fallbackError = true;
    try {
        handle->error = message;
        handle->fallbackError = false;
    } catch (...) { handle->poisoned = true; }
    if (handle->poisoned) {
        handle->tokens.clear();
        handle->results.clear();
    }
    return handleError(handle);
}

void resetCalleeInference(Handle *handle);
void forgetDiscovered(Handle *handle, bool record);
void dropTemporaryFunctions(Handle *handle);

template <typename Operation>
const char *mutate(Handle *handle, Operation operation) noexcept {
    if (handle->arch == nullptr || handle->poisoned) return "Decompiler handle is unavailable";
    bool nativeMutation = false;
    try {
        // A change of symbols, prototypes, overrides or settings can change any kept callee verdict.
        nativeMutation = true;
        dropTemporaryFunctions(handle);
        forgetDiscovered(handle, false);
        resetCalleeInference(handle);
        nativeMutation = false;
        operation(nativeMutation);
        handle->error.clear();
        handle->fallbackError = false;
        return nullptr;
    } catch (const LowlevelError &error) {
        return setError(handle, error.explain.c_str());
    } catch (const DecoderError &error) {
        handle->unsafeCleanup |= nativeMutation;
        return setError(handle, error.explain.c_str(), true);
    } catch (const std::exception &error) {
        handle->unsafeCleanup |= nativeMutation;
        return setError(handle, error.what(), true);
    } catch (...) {
        handle->unsafeCleanup |= nativeMutation;
        return setError(handle, "Unexpected native decompiler exception", true);
    }
}

struct DeleteArchitecture {
    void operator()(MemArchitecture *arch) const noexcept {
        try { delete arch; } catch (...) {}
    }
};

void failDecompilation(Handle *handle, Funcdata *function, const char *message, bool recover) noexcept {
    setError(handle, message, true);
    if (handle->unsafeCleanup) return;
    try {
        handle->arch->print->setOutputStream(nullptr);
        handle->arch->print->clear();
        if (recover && !handle->fallbackError) {
            if (function != nullptr) handle->arch->clearAnalysis(function);
            handle->poisoned = false;
        }
    } catch (...) { handle->unsafeCleanup = true; }
}

struct DetachOutput {
    rampage::TokenEmitter *emitter;
    ~DetachOutput() noexcept { emitter->EmitNoMarkup::setOutputStream(nullptr); }
};

class LimitedOutput : public std::streambuf {
    std::string data;
protected:
    pos_type seekoff(off_type offset, std::ios_base::seekdir direction,
                     std::ios_base::openmode mode) override {
        if (offset == 0 && direction == std::ios_base::cur && mode == std::ios_base::out)
            return pos_type(data.size());
        return pos_type(off_type(-1));
    }
    pos_type seekpos(pos_type position, std::ios_base::openmode mode) override {
        if (position == pos_type(data.size()) && mode == std::ios_base::out) return position;
        return pos_type(off_type(-1));
    }
    int_type overflow(int_type character) override {
        if (traits_type::eq_int_type(character, traits_type::eof())) return traits_type::not_eof(character);
        if (data.size() >= 4 * 1024 * 1024) throw LowlevelError("Decompiler output limit exceeded");
        data.push_back(traits_type::to_char_type(character));
        return character;
    }
    std::streamsize xsputn(const char *text, std::streamsize count) override {
        if (count < 0 || uint64_t(count) > 4 * 1024 * 1024 - data.size())
            throw LowlevelError("Decompiler output limit exceeded");
        data.append(text, count);
        return count;
    }
public:
    const std::string &str() const { return data; }
};

void ensureDecompilerStarted(const char *home) {
    static bool started = false;
    static bool failed = false;
    if (failed) throw LowlevelError("Decompiler library initialization failed; restart required");
    if (started) return;
    failed = true;
    startDecompilerLibrary(home);
    started = true;
    failed = false;
}

constexpr size_t decodeMaxOps = 128;
constexpr size_t decodeMaxInputs = 16;
constexpr size_t decodeMaxSpaces = 32;
constexpr size_t decodeMaxWindow = 65536;

struct DecodeSpace {
    uint32_t id, kind, addressSize, wordSize;
    uint64_t highest;
    char name[64];
};

struct DecodeMetadata {
    uint32_t status, alignment, spaceCount, codeSpace;
    // Translator data byte order and default code space byte order, as loaded from the SLA.
    uint32_t bigEndian, codeBigEndian;
    char error[256];
    char processorHelper[256];
    DecodeSpace spaces[decodeMaxSpaces];
};

struct DecodeNode {
    uint32_t space, size;
    uint64_t offset;
    uint32_t selector, selectorSpace;
};

struct DecodeOp {
    uint32_t opcode, inputCount, hasOutput;
    char name[32];
    uint64_t address;
    DecodeNode output;
    DecodeNode inputs[decodeMaxInputs];
};

struct DecodeResult {
    uint32_t status, length, extent, opCount, spaceCount, codeSpace;
    uint32_t contextMediatedFlow;
    uint32_t processorHelperRequired;
    char mnemonic[256];
    char operands[3840];
    char error[256];
    DecodeSpace spaces[decodeMaxSpaces];
    DecodeOp ops[decodeMaxOps];
};

struct DecodeLimit : public std::exception {};

template<size_t N> void decodeText(char (&output)[N], const string &text) {
    if (text.size() >= N) throw DecodeLimit();
    memcpy(output, text.data(), text.size());
    output[text.size()] = 0;
}

// This loader deliberately does not share MemImage's data/zero-fill semantics.
class DecodeImage : public LoadImage {
public:
    AddrSpace *code = nullptr;
    uintb base = 0;
    std::vector<uint1> bytes;
    bool padded = false;
    DecodeImage() : LoadImage("instruction-window") {}

    void require(int4 size, const Address &address) const {
        if (address.getSpace() != code || size <= 0 || address.getOffset() < base)
            throw DataUnavailError("Instruction window is unavailable");
        uintb offset = address.getOffset() - base;
        if (offset >= bytes.size() || uintb(size) > bytes.size() - offset)
            throw DataUnavailError("Instruction extends beyond backed executable bytes");
    }

    void loadInstruction(uint1 *output, int4 size, const Address &address) override {
        require(1, address);
        if (size < 0 || size_t(size) > decodeMaxWindow) throw DecodeLimit();
        size_t offset = size_t(address.getOffset() - base);
        size_t amount = std::min<size_t>(size, bytes.size() - offset);
        memcpy(output, bytes.data() + offset, amount);
        memset(output + amount, 0, size_t(size) - amount);
        padded = padded || amount != size_t(size);
    }

    void validateInstruction(int4 size, const Address &address) override {
        if (size > 16) throw BadDataError("Instruction exceeds the 16-byte parser buffer");
        require(size, address);
    }
    void loadFill(uint1 *, int4, const Address &) override {
        throw DataUnavailError("Instruction decoder cannot read data or unrelated address spaces");
    }
    string getArchType() const override { return "instruction-window"; }
    void adjustVma(long) override {}
};

class DecodeSleigh : public Sleigh {
public:
    DecodeSleigh(LoadImage *image, ContextDatabase *context) : Sleigh(image, context) {}
    bool hasContextCommits(const Address &address) const {
        return rampage::hasContextCommits(*obtainContext(address, ParserContext::disassembly));
    }
};

struct DecodeHandle {
    DecodeImage image;
    ContextInternal context;
    std::unique_ptr<DecodeSleigh> sleigh;
    char error[256]{};
    std::string processorHelper;
    // Interpreting decoders keep context commits (ARM IT blocks); window decoders never do.
    bool contextCommits = false;
    bool movesFloats = false;  // whether the p-code needs MoveEmit
};

void decodeError(char *output, const char *message) noexcept {
    if (message == nullptr) message = "Unknown native decoder error";
    size_t length = 0;
    while (length < 255 && message[length] != 0) ++length;
    memcpy(output, message, length);
    output[length] = 0;
}

class DecodeAssembly : public AssemblyEmit {
    DecodeResult &result;
public:
    explicit DecodeAssembly(DecodeResult &output) : result(output) {}
    void dump(const Address &, const string &mnemonic, const string &operands) override {
        decodeText(result.mnemonic, mnemonic);
        decodeText(result.operands, operands);
    }
};

class DecodePcode : public PcodeEmit {
    DecodeResult &result;
    const Sleigh &sleigh;
    // Ops past the result's own `decodeMaxOps` (extended decoding only): `extra[index - decodeMaxOps]`.
    DecodeOp *extra;
    size_t extraCapacity;

    uint32_t spaceId(AddrSpace *space) const {
        for (int4 i = 0; i < sleigh.numSpaces(); ++i) {
            if (sleigh.getSpace(i) == space) return uint32_t(i);
        }
        throw LowlevelError("P-code refers to an unknown address-space identity");
    }

    DecodeNode node(const VarnodeData &value, bool selector) const {
        DecodeNode output{};
        output.space = spaceId(value.space);
        output.size = value.size;
        if (selector) {
            if (value.space != sleigh.getConstantSpace())
                throw LowlevelError("LOAD/STORE space selector is not a constant");
            output.selector = 1;
            output.selectorSpace = spaceId(value.getSpaceFromConst());
        } else output.offset = value.offset;
        return output;
    }

public:
    DecodePcode(DecodeResult &output, const Sleigh &translator, DecodeOp *overflow, size_t capacity)
        : result(output), sleigh(translator), extra(overflow), extraCapacity(capacity) {}
    void dump(const Address &address, OpCode opcode, VarnodeData *output,
              VarnodeData *inputs, int4 count) override {
        size_t index = result.opCount;
        if (index >= decodeMaxOps + extraCapacity || count < 0 || size_t(count) > decodeMaxInputs)
            throw DecodeLimit();
        DecodeOp &op = index < decodeMaxOps ? result.ops[index] : extra[index - decodeMaxOps];
        op = DecodeOp{};
        result.opCount++;
        op.opcode = uint32_t(opcode);
        decodeText(op.name, get_opname(opcode));
        op.address = address.getOffset();
        op.inputCount = uint32_t(count);
        op.hasOutput = output != nullptr;
        if (output != nullptr) op.output = node(*output, false);
        for (int4 i = 0; i < count; ++i)
            op.inputs[i] = node(inputs[i], i == 0 && (opcode == CPUI_LOAD || opcode == CPUI_STORE));
    }
};

template<typename Result> void decodeSpaces(const Sleigh &sleigh, Result &result) {
    if (sleigh.numSpaces() < 0 || size_t(sleigh.numSpaces()) > decodeMaxSpaces) throw DecodeLimit();
    result.spaceCount = uint32_t(sleigh.numSpaces());
    for (int4 i = 0; i < sleigh.numSpaces(); ++i) {
        AddrSpace *space = sleigh.getSpace(i);
        if (space == nullptr) continue;
        DecodeSpace &out = result.spaces[i];
        out.id = uint32_t(i);
        out.kind = uint32_t(space->getType());
        out.addressSize = uint32_t(space->getAddrSize());
        out.wordSize = uint32_t(space->getWordSize());
        out.highest = space->getHighest();
        decodeText(out.name, space->getName());
        if (space == sleigh.getDefaultCodeSpace()) result.codeSpace = uint32_t(i);
    }
}

bool identifier(const char *text) {
    if (text == nullptr || text[0] == '\0' || std::isdigit(static_cast<unsigned char>(text[0]))) return false;
    for (const char *at = text; *at != '\0'; ++at)
        if (!std::isalnum(static_cast<unsigned char>(*at)) && *at != '_') return false;
    return std::strlen(text) <= 256;
}

NamedGlobalScope &namedGlobals(Handle *handle) {
    auto *scope = dynamic_cast<NamedGlobalScope *>(handle->arch->symboltab->getGlobalScope());
    if (scope == nullptr) throw LowlevelError("Global scope does not name data");
    return *scope;
}

// Whether callee inference keeps its verdicts for the engine's life (see deriveLocked): Cortex-M firmware, which has
// no vftables.
bool keepsInference(const Handle *handle) {
    return handle->vtables.empty() && (handle->inferCalleeEffects || handle->deriveCalleePrototypes);
}

// A decompilation adds the globals it discovers to the global scope, typed as it used them, and the next one reads
// them back: what one function decompiles to would then depend on which were decompiled before it, and on which
// callees were derived in the same request. So every analysis (a top-level one, a callee derivation) starts without
// them, as Ghidra's own decompiler starts each function from the program's symbols. Clears the kept analyses that could refer to them first; `record` says whether to record the next ones.
void forgetDiscovered(Handle *handle, bool record) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    for (uintb entry : handle->analysed) {
        Funcdata *function = global->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
        if (function != nullptr) arch->clearAnalysis(function);
    }
    handle->analysed.clear();
    NamedGlobalScope &scope = namedGlobals(handle);
    scope.forgetDiscovered();
    scope.recording = record;
}

// Where callee inference is kept, unregisters the functions a decompilation registered for an address that was
// not a function, so no later decompilation sees them as call or branch targets, and forgets every verdict taken
// while they were registered.
void dropTemporaryFunctions(Handle *handle) {
    if (!keepsInference(handle) || handle->temporaryFunctions.empty()) return;
    forgetDiscovered(handle, false);
    resetCalleeInference(handle);
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    std::set<uintb> temporary = std::move(handle->temporaryFunctions);
    handle->temporaryFunctions.clear();
    for (uintb entry : temporary) {
        Funcdata *function = global->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
        if (function == nullptr) continue;
        arch->clearAnalysis(function);
        global->removeSymbol(function->getSymbol());
    }
}

// Readies `function` for an analysis that starts as on a fresh engine: no discovered globals, and no memory of a previous analysis reaching Ghidra's type propagation limit (Funcdata::clear keeps it,
// and a second analysis would then skip the propagation passes the first ran). Nor of one it was restarted in, to remove dead
// code later: analysed only once, it would miss the globals the first turn finds (`&uRam20000000`).
void freshAnalysis(Handle *handle, Funcdata *function) {
    // Both keep them: the override, and the analysis it was applied to (HeritageInfo::reset).
    Architecture *arch = handle->arch;
    for (int4 i = 0; i < arch->numSpaces(); ++i) {
        AddrSpace *space = arch->getSpace(i);
        if (space != nullptr && function->getOverride().hasDeadcodeDelay(space))
            function->setDeadCodeDelay(space, space->getDeadcodeDelay());
    }
    rampage::clearDeadcodeDelays(function->getOverride());
    forgetDiscovered(handle, true);
    rampage::clearTypeRecoveryExceeded(*function);
}

// Registers the pairs of registers the calling conventions pass or return a value in, whole or with a shorter upper
// part, in a fixed order. Ghidra gives each pair its place in the join space when an analysis first needs it and
// orders variables by it, so which of two is `axVar4` would depend on what was decompiled before.
void registerJoins(Architecture *arch) {
    TypeFactory *types = arch->types;
    int4 width = types->getSizeOfPointer();
    auto pairs = [&](const std::vector<ParameterPieces> &places) {
        for (const ParameterPieces &place : places) {
            if (place.addr.isInvalid() || place.addr.getSpace()->getType() != IPTR_JOIN) continue;
            const JoinRecord *join = arch->findJoin(place.addr.getOffset());
            if (join->numPieces() != 2) continue;
            const VarnodeData &whole = join->getPiece(0), &lower = join->getPiece(1);
            for (int4 size = 1; size <= int4(whole.size); size *= 2) {
                Address upper = whole.getAddr();
                if (upper.isBigEndian()) upper = upper + (int4(whole.size) - size);
                arch->constructJoinAddress(arch->translate, upper, size, lower.getAddr(), int4(lower.size));
            }
        }
    };
    for (const auto &[name, model] : arch->protoModels) {
        for (int4 before = 0; before < 8; ++before) {
            PrototypePieces pieces;
            pieces.model = model;
            pieces.outtype = types->getBase(2 * width, TYPE_INT);
            pieces.firstVarArgSlot = -1;
            pieces.intypes.assign(before, types->getBase(width, TYPE_INT));
            pieces.intypes.push_back(types->getBase(2 * width, TYPE_INT));
            std::vector<ParameterPieces> places;
            try {
                model->assignParameterStorage(pieces, places, true);
            } catch (const LowlevelError &) {
                continue;
            }
            pairs(places);
        }
    }
}

// Callee register effects. Ghidra assumes every call clobbers what the calling convention says it may (r0-r3 and
// r12 on ARM), so a caller that keeps a value in r1 across a call to a leaf that never touches r1 (as GCC's
// -fipa-ra and LLVM's IPRA do) loses it: the next call's argument reads as `extraout_r1` or disappears. From the
// callee's own p-code, rampage marks the clobberable registers it (and every function it calls) never writes as
// unaffected, the way a <prototype> with <unaffected> children would.
enum class WritesResult { Known, Unknown, Limited };

constexpr int4 calleeWritesDepth = 16;
constexpr size_t calleeWritesBudget = 256;

bool overlaps(const VarnodeData &a, const VarnodeData &b) {
    return a.space == b.space && a.offset < b.offset + b.size && b.offset < a.offset + a.size;
}

// A direct call's target. Flow following replaces a CALL's address input with its call specification (an `fspec`
// space constant), so the address comes from the specification.
Address callTarget(const Funcdata &function, const PcodeOp *op) {
    const FuncCallSpecs *call = function.getCallSpecs(op);
    if (call != nullptr) return call->getEntryAddress();
    return op->getIn(0)->getAddr();
}

bool unknownUserOp(Architecture *arch, const PcodeOp *op) {
    UserPcodeOp *userop = arch->userops.getOp(uint4(op->getIn(0)->getOffset()));
    if (userop == nullptr) return true;
    std::string name = userop->getName();
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    // A supervisor call runs a handler whose register use the caller cannot see.
    return name.find("software") != std::string::npos || name.find("supervisor") != std::string::npos;
}

// The bytes of `storage` that are argument registers' (Handle::argumentBytes).
ArgumentBytes argumentBytes(const Handle *handle, const VarnodeData &storage) {
    ArgumentBytes bytes;
    for (uint4 at = 0; at < storage.size; ++at) {
        auto found = handle->argumentBytes.find({storage.space, storage.offset + at});
        if (found != handle->argumentBytes.end()) bytes.set(found->second);
    }
    return bytes;
}

ArgumentBytes argumentBytes(const Handle *handle, const Varnode *value) {
    VarnodeData storage;
    storage.space = value->getSpace();
    storage.offset = value->getOffset();
    storage.size = value->getSpace()->getType() == IPTR_PROCESSOR ? uint4(value->getSize()) : 0;
    return argumentBytes(handle, storage);
}

void indexArgumentBytes(Handle *handle) {
    ProtoModel *model = handle->arch->defaultfp;
    if (model == nullptr || !handle->argumentBytes.empty()) return;
    std::map<VarnodeData, std::string> registers;
    handle->arch->translate->getAllRegisters(registers);
    for (const auto &[storage, name] : registers) {
        if (storage.size > 16 || !model->possibleInputParam(storage.getAddr(), int4(storage.size))) continue;
        for (uint4 at = 0; at < storage.size && handle->argumentBytes.size() < ArgumentBytes().size(); ++at)
            handle->argumentBytes.emplace(std::make_pair(storage.space, storage.offset + at),
                                          handle->argumentBytes.size());
    }
    // The order comes from laying out a prototype of enough parameters of one kind.
    TypeFactory *types = handle->arch->types;
    int4 pointer = types->getSizeOfPointer();
    std::vector<VarnodeData> order[2];
    Datatype *kinds[2] = {types->getBase(pointer, TYPE_INT), types->getBase(pointer == 4 ? 4 : 8, TYPE_FLOAT)};
    for (int4 kind = 0; kind < 2; ++kind) {
        PrototypePieces pieces;
        pieces.model = model;
        pieces.outtype = types->getTypeVoid();
        pieces.firstVarArgSlot = -1;
        pieces.intypes.assign(16, kinds[kind]);
        std::vector<ParameterPieces> places;
        try {
            model->assignParameterStorage(pieces, places, true);
        } catch (const LowlevelError &) {
            continue;
        }
        for (size_t i = 1; i < places.size(); ++i) {
            VarnodeData storage;
            storage.space = places[i].addr.getSpace();
            storage.offset = places[i].addr.getOffset();
            storage.size = uint4(kinds[kind]->getSize());
            if (storage.space == nullptr || storage.space->getType() != IPTR_PROCESSOR) break;
            ArgumentBytes bytes = argumentBytes(handle, storage);
            // Without float registers, or after the last, floats go in the integer ones.
            const auto &integers = handle->argumentOrder[0];
            bool integer = kind == 1 && std::any_of(integers.begin(), integers.end(), [&](const ArgumentBytes &other) {
                return (other & bytes).any();
            });
            if (bytes.none() || integer) break;
            handle->argumentOrder[kind].push_back(bytes);
            if (kind == 1) handle->floatStorage.emplace_back(storage.space, storage.offset);
            order[kind].push_back(storage);
        }
    }
    ghidra::ParamActive listed(false);
    for (int4 kind = 0; kind < 2; ++kind)
        for (const VarnodeData &storage : order[kind]) {
            listed.registerTrial(storage.getAddr(), int4(storage.size));
            listed.getTrial(listed.getNumTrials() - 1).markActive();
        }
    model->deriveInputMap(&listed);
    if (handle->arch->coreRegistersFirst) rampage::sortCoreBeforeFloat(listed);
    for (int4 i = 0; i < listed.getNumTrials(); ++i) {
        const ghidra::ParamTrial &trial = listed.getTrial(i);
        if (!trial.isUsed()) {
            handle->argumentList.clear();
            break;
        }
        VarnodeData storage;
        storage.space = trial.getAddress().getSpace();
        storage.offset = trial.getAddress().getOffset();
        storage.size = uint4(trial.getSize());
        handle->argumentList.emplace_back(
            argumentBytes(handle, storage),
            handle->arch->translate->getRegisterName(storage.space, storage.offset, int4(storage.size)));
    }
    // PowerPC saves f1 to f8. The other conventions with float registers for variadic arguments, AArch64 and x86-64,
    // have vectors there.
    if (handle->arch->selectedLanguage().compare(0, 7, "PowerPC") == 0) handle->floatRegisterSize = 8;
    for (const char *processor : {"ARM:", "MIPS:", "RISCV:"})
        if (handle->arch->selectedLanguage().compare(0, strlen(processor), processor) == 0)
            handle->savesAllArguments = true;
    // Where a value goes that one register returns.
    for (Datatype *kind : {kinds[0], types->getBase(4, TYPE_FLOAT), types->getBase(8, TYPE_FLOAT)}) {
        PrototypePieces pieces;
        pieces.model = model;
        pieces.outtype = kind;
        pieces.firstVarArgSlot = -1;
        std::vector<ParameterPieces> places;
        try {
            model->assignParameterStorage(pieces, places, true);
        } catch (const LowlevelError &) {
            continue;
        }
        if (places.empty() || places[0].addr.isInvalid()
            || places[0].addr.getSpace()->getType() != IPTR_PROCESSOR)
            continue;
        VarnodeData storage;
        storage.space = places[0].addr.getSpace();
        storage.offset = places[0].addr.getOffset();
        storage.size = uint4(kind->getSize());
        handle->arch->resultRegisters.push_back(storage);
    }
}

// Fills FlowFacts::reads, ::passed and ::unread from raw flow: a forward walk of which argument register bytes may
// still hold what the function was entered with, and which of them some path has not read. A call ends that for all of
// them (a callee may write any argument register).
//
// Storing such a register in the frame is not reading it. A variadic function saves the registers after its named
// parameters there, reads some back (`va_arg`, also only on some paths, as `open` does), and compilers forward the
// saved value, so a register that is both saved and used may still be one its callers never set. The registers it does
// not save tell which are named: a parameter comes before every unnamed one, so a saved register counts as read only
// where a later one of its kind is read and not saved, or where it is the first (C has no variadic function without a
// named parameter). Where such a function saves all the registers left (ARM, MIPS, RISC-V), only a run up to the last
// one is such a save, and any other keeps a parameter. A variadic function saves whole registers, as it does not know
// what they hold: a narrower store (`mov dword ptr [rbp - 4], esi`, `movss dword ptr [rsp + 4], xmm0`) keeps a named
// parameter. A `push` of other registers too (`push {r3, lr}`) saves or aligns, and says nothing.
//
// A register read where some path has given it a value of the function's own (`int found; if (c) found = 1; ... if (c)
// use(found);`) may be a local variable not set on the others: it counts only where every path reads what it was
// entered with, or where that value was itself made from the register's (`p = p->next`).
void argumentFlow(Handle *handle, const Funcdata &scratch, FlowFacts &facts) {
    using Storage = std::pair<const AddrSpace *, uintb>;
    indexArgumentBytes(handle);
    const BlockGraph &blocks = scratch.getBasicBlocks();
    if (blocks.getSize() == 0 || handle->argumentBytes.empty()) return;
    const VarnodeData &stackPointer = handle->arch->getStackSpace()->getSpacebase(0);
    auto storageOf = [](const Varnode *value) { return Storage(value->getSpace(), value->getOffset()); };
    // Pushes: instructions that store and move the stack pointer; and those of them that store another register.
    std::set<Address> moves, others;
    for (auto iter = scratch.beginOpAll(); iter != scratch.endOpAll(); ++iter) {
        const PcodeOp *op = iter->second;
        const Varnode *out = op->getOut();
        if (out != nullptr && out->getSpace() == stackPointer.space && out->getOffset() == stackPointer.offset)
            moves.insert(op->getAddr());
        if (op->code() == CPUI_STORE && op->getIn(2)->getSpace()->getType() == IPTR_PROCESSOR
            && argumentBytes(handle, op->getIn(2)).none())
            others.insert(op->getAddr());
    }
    struct State {
        // What may still be the entry's; what on every path is, or was made from it; what some path has not read.
        ArgumentBytes held, own, unread;
        std::set<Storage> frame;  // registers and temporaries holding an address in the frame
        std::map<Storage, ArgumentBytes> halves;  // callee-saved registers holding what one float register did
        bool seen = false;
    };
    // The blocks of flow just followed have no index of their own yet.
    std::map<const FlowBlock *, size_t> position;
    for (int4 i = 0; i < blocks.getSize(); ++i) position[blocks.getBlock(i)] = size_t(i);
    std::vector<State> states(position.size());
    states[0].held.set();
    states[0].own.set();
    states[0].unread.set();
    states[0].frame.insert(Storage(stackPointer.space, stackPointer.offset));
    states[0].seen = true;
    // Read or stored where they are the entry's on every path, and read where they may be a local variable's.
    ArgumentBytes read, saved, kept, unsure;
    auto whole = [&](const Varnode *value) {
        for (const ArgumentBytes &floats : handle->argumentOrder[1])
            if ((floats & argumentBytes(handle, value)).any()) return value->getSize() >= handle->floatRegisterSize;
        return value->getSize() >= handle->arch->types->getSizeOfPointer();
    };
    // Takes `now` through a block; `record` once the states no longer change.
    auto walk = [&](const BlockBasic *block, State &now, bool record) {
        // Temporaries holding a copy of an argument register, and the register bytes others are made from.
        std::map<Storage, ArgumentBytes> copies, origins;
        // What the instruction at hand moves out of float registers one at a time.
        Address instruction;
        ArgumentBytes moved;
        auto look = [&](const std::map<Storage, ArgumentBytes> &temporaries, const Varnode *value,
                        const ArgumentBytes &registers) {
            if (value->getSpace()->getType() != IPTR_INTERNAL) return argumentBytes(handle, value) & registers;
            auto found = temporaries.find(storageOf(value));
            return found == temporaries.end() ? ArgumentBytes() : found->second;
        };
        auto leave = [&](uintb target) {
            if (record && now.unread.any()) facts.unread[target] |= now.unread;
        };
        // One read of two float registers is of a double.
        auto noteWide = [&](const Varnode *value, const ArgumentBytes &bytes) {
            if (!record || value->getSpace()->getType() != IPTR_PROCESSOR || bytes.count() != 8) return;
            for (const ArgumentBytes &floats : handle->argumentOrder[1])
                if (floats.count() == 4 && (floats & bytes) == floats) facts.wide.insert(storageOf(value));
        };
        auto reads = [&](const Varnode *value, const ArgumentBytes &bytes) {
            const ArgumentBytes sure = bytes & look(origins, value, now.own);
            read |= record ? sure : ArgumentBytes();
            unsure |= record ? bytes & ~sure : ArgumentBytes();
            now.unread &= ~bytes;
            noteWide(value, sure);
        };
        for (auto iter = block->beginOp(); iter != block->endOp(); ++iter) {
            const PcodeOp *op = *iter;
            const Varnode *out = op->getOut();
            OpCode code = op->code();
            // `vmov r0, r1, d0` is one read of a double as well, though it names a half at a time.
            if (op->getAddr() != instruction) moved.reset();
            instruction = op->getAddr();
            if (record && code == CPUI_COPY && op->getIn(0)->getSize() == 4) {
                moved |= look(origins, op->getIn(0), now.own);
                const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
                for (size_t i = 0; i + 1 < floats.size(); i += 2)
                    if (floats[i].count() == 4 && ((floats[i] | floats[i + 1]) & ~moved).none())
                        facts.wide.insert(handle->floatStorage[i]);
            }
            if (code == CPUI_CALL || code == CPUI_CALLIND) {
                Address target = code == CPUI_CALL ? callTarget(scratch, op) : Address();
                // The registers a call through a pointer reads to find its target.
                if (code == CPUI_CALLIND) reads(op->getIn(0), look(copies, op->getIn(0), now.held));
                if (!target.isInvalid() && target.getSpace() == handle->arch->getDefaultCodeSpace()) {
                    if (record) facts.passed[target.getOffset()] |= now.held & now.own;
                    leave(target.getOffset());
                } else {
                    if (record) facts.offered |= now.held & now.own;
                    leave(noCallee);
                }
                now.held.reset();
                now.own.reset();
                now.unread.reset();
                copies.clear();
                origins.clear();
                continue;
            }
            // A read of two registers as one that hold the halves of a double.
            for (int4 slot = 0; slot < op->numInput() && record && !now.halves.empty(); ++slot) {
                const Varnode *in = op->getIn(slot);
                if (in->getSize() != 8 || in->getSpace()->getType() != IPTR_PROCESSOR) continue;
                auto low = now.halves.find(storageOf(in));
                auto high = now.halves.find(Storage(in->getSpace(), in->getOffset() + 4));
                if (low == now.halves.end() || high == now.halves.end()) continue;
                const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
                for (size_t i = 0; i + 1 < floats.size(); i += 2)
                    if (low->second == floats[i] && high->second == floats[i + 1])
                        facts.wide.insert(handle->floatStorage[i]);
            }
            // Ghidra puts `r0 = r0` at an ARM indirect call.
            if (code == CPUI_COPY && storageOf(op->getIn(0)) == storageOf(out)) continue;
            bool frame = false;
            ArgumentBytes origin;
            for (int4 slot = 0; slot < op->numInput(); ++slot) {
                frame |= now.frame.count(storageOf(op->getIn(slot))) != 0;
                origin |= look(origins, op->getIn(slot), now.own);
            }
            // `xor edx, edx` reads nothing.
            bool cleared = (code == CPUI_INT_XOR || code == CPUI_INT_SUB)
                && storageOf(op->getIn(0)) == storageOf(op->getIn(1));
            if (cleared) origin.reset();
            ArgumentBytes copied;
            for (int4 slot = 0; slot < op->numInput() && !cleared; ++slot) {
                ArgumentBytes bytes = look(copies, op->getIn(slot), now.held);
                if (bytes.none()) continue;
                if (code == CPUI_STORE && slot == 2 && now.frame.count(storageOf(op->getIn(1))) != 0) {
                    if (moves.count(op->getAddr()) != 0 && others.count(op->getAddr()) != 0) continue;
                    const ArgumentBytes sure = bytes & look(origins, op->getIn(2), now.own);
                    if (whole(op->getIn(2))) {
                        saved |= record ? sure : ArgumentBytes();
                    } else {
                        kept |= record ? sure : ArgumentBytes();
                        unsure |= record ? bytes & ~sure : ArgumentBytes();
                        now.unread &= ~bytes;
                    }
                    noteWide(op->getIn(2), sure);
                    continue;
                }
                if (out != nullptr && out->getSpace()->getType() == IPTR_INTERNAL
                    && (code == CPUI_COPY || code == CPUI_INT_ZEXT || code == CPUI_INT_SEXT || code == CPUI_SUBPIECE)) {
                    copied |= bytes;
                    continue;
                }
                reads(op->getIn(slot), bytes);
            }
            if (out == nullptr) continue;
            if (out->getSpace()->getType() == IPTR_INTERNAL) {
                copies[storageOf(out)] = copied;
                origins[storageOf(out)] = origin;
            }
            ArgumentBytes written = argumentBytes(handle, out);
            if (record && (written & now.unread).any()) facts.unread[noCallee] |= written & now.unread;
            now.held &= ~written;
            now.unread &= ~written;
            const uintb end = out->getOffset() + uintb(out->getSize());
            for (auto half = now.halves.begin(); half != now.halves.end();) {
                const bool lost = half->first.first == out->getSpace() && half->first.second < end
                    && out->getOffset() < half->first.second + 4;
                half = lost ? now.halves.erase(half) : std::next(half);
            }
            // `vmov s16, s2`, `vmov s17, s3` keep a double over a call.
            if (code == CPUI_COPY && out->getSize() == 4 && out->getSpace()->getType() == IPTR_PROCESSOR
                && handle->arch->defaultfp->hasEffect(out->getAddr(), 4) == ghidra::EffectRecord::unaffected)
                for (const ArgumentBytes &floats : handle->argumentOrder[1])
                    if (floats.count() == 4 && origin == floats) now.halves[storageOf(out)] = floats;
            if ((written & origin).none()) now.own &= ~written;
            // `or $fp, $sp, $zero`
            bool address = frame
                && (code == CPUI_COPY || code == CPUI_INT_ADD || code == CPUI_INT_SUB || code == CPUI_INT_AND
                    || code == CPUI_INT_OR || code == CPUI_INT_ZEXT || code == CPUI_INT_SEXT || code == CPUI_SUBPIECE);
            if (address) now.frame.insert(storageOf(out));
            else now.frame.erase(storageOf(out));
        }
        if (block->sizeOut() == 0) leave(noCallee);
        for (auto iter = now.frame.begin(); iter != now.frame.end();)
            iter = iter->first->getType() == IPTR_INTERNAL ? now.frame.erase(iter) : std::next(iter);
    };
    std::vector<size_t> queue{0};
    while (!queue.empty()) {
        size_t index = queue.back();
        queue.pop_back();
        State now = states[index];
        const auto *block = static_cast<const BlockBasic *>(blocks.getBlock(int4(index)));
        walk(block, now, false);
        for (int4 edge = 0; edge < block->sizeOut(); ++edge) {
            size_t next = position.at(block->getOut(edge));
            State &merged = states[next];
            State before = merged;
            if (!merged.seen) {
                merged = now;
                merged.seen = true;
            } else {
                merged.held |= now.held;
                merged.own &= now.own;
                merged.unread |= now.unread;
                for (auto iter = merged.frame.begin(); iter != merged.frame.end();)
                    iter = now.frame.count(*iter) == 0 ? merged.frame.erase(iter) : std::next(iter);
                for (auto iter = merged.halves.begin(); iter != merged.halves.end();) {
                    auto same = now.halves.find(iter->first);
                    const bool kept = same != now.halves.end() && same->second == iter->second;
                    iter = kept ? std::next(iter) : merged.halves.erase(iter);
                }
            }
            if (before.seen && before.held == merged.held && before.own == merged.own
                && before.unread == merged.unread && before.frame == merged.frame && before.halves == merged.halves)
                continue;
            queue.push_back(next);
        }
    }
    for (size_t index = 0; index < states.size(); ++index) {
        if (!states[index].seen) continue;
        State now = states[index];
        walk(static_cast<const BlockBasic *>(blocks.getBlock(int4(index))), now, true);
    }
    for (const auto &[target, bytes] : facts.unread) unsure &= ~bytes;
    read |= unsure;
    ArgumentBytes named;
    for (int4 kind = 0; kind < 2; ++kind) {
        const std::vector<ArgumentBytes> &order = handle->argumentOrder[kind];
        size_t last = 0;
        if (handle->savesAllArguments) {
            size_t run = order.size();
            while (run > 0 && (order[run - 1] & saved).any()) --run;
            for (size_t i = 0; i < run; ++i) named |= order[i];
        }
        for (size_t i = 0; i < order.size(); ++i)
            if ((order[i] & (read | kept)).any() && (order[i] & saved).none()) last = i;
        for (size_t i = 0; i < order.size() && (i < last || (i == 0 && kind == 0)); ++i) named |= order[i];
    }
    ArgumentBytes unnamed = saved & ~named;
    facts.reads = (read | kept | saved) & ~unnamed;
    for (auto &[target, bytes] : facts.passed) bytes &= ~unnamed;
    facts.offered &= ~unnamed;
}

// Whether `call` is a jump made a call: its instruction returns after it.
bool jumpCall(const Funcdata &function, const PcodeOp *call) {
    for (auto iter = function.beginOp(call->getAddr()); iter != function.endOp(call->getAddr()); ++iter)
        if (iter->second->code() == CPUI_RETURN && iter->second->getHaltType() == 0) return true;
    return false;
}

// Whether `entry` stands for code that is not there: the slot of a function an object file leaves undefined, which holds
// only a jump to itself marked as a call (rampage_decomp_tail_call). Followed, it is a loop that reads and writes
// nothing, which says nothing about the function.
bool missingCode(const Handle *handle, const Funcdata &function) {
    const Address &entry = function.getAddress();
    if (handle->tailCalls.count(entry.getOffset()) == 0) return false;
    for (auto iter = function.beginOp(entry); iter != function.endOp(entry); ++iter) {
        const OpCode code = iter->second->code();
        if (code == CPUI_BRANCH || code == CPUI_CALL) return callTarget(function, iter->second) == entry;
    }
    return false;
}

// The most operations of a function followed for its facts. One of the largest functions, with its switches, can take
// more memory than a worker may have, and then a small function that calls it does not decompile.
constexpr size_t flowOperations = 65536;

// The facts of the function at `entry` (FlowFacts), from the raw p-code of every instruction reachable from it in a
// scratch function, without touching the registered function's own analysis state. They depend only on its code
// and on which addresses are registered functions, so they are kept until resetCalleeInference.
const FlowFacts &flowFacts(Handle *handle, uintb entry) {
    auto found = handle->flowFacts.find(entry);
    if (found != handle->flowFacts.end()) return found->second;
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    Scope *global = arch->symboltab->getGlobalScope();
    Address start(code, entry);
    FlowFacts facts;
    // Warnings about the scratch function are none about the function there, whose C may be printed next.
    struct Aside {
        Architecture *arch;
        ghidra::CommentDatabaseInternal own;
        ghidra::CommentDatabase *previous = arch->commentdb;
        explicit Aside(Architecture *arch) : arch(arch) { arch->commentdb = &own; }
        ~Aside() { arch->commentdb = previous; }
    } aside(arch);
    try {
        Funcdata scratch("rampage_callee_writes", "rampage_callee_writes", global, start, nullptr);
        rampage::followFlow(scratch, Address(code, 0), Address(code, code->getHighest()), flowOperations);
        facts.unknown = scratch.hasUnimplemented() || scratch.hasBadData() || missingCode(handle, scratch);
        facts.operations = size_t(std::distance(scratch.beginOpAll(), scratch.endOpAll()));
        facts.undecoded = facts.unknown;
        if (!facts.undecoded) argumentFlow(handle, scratch, facts);
        const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
        std::map<Address, ArgumentBytes> written;
        for (auto iter = scratch.beginOpAll(); floats.size() > 1 && iter != scratch.endOpAll(); ++iter) {
            const Varnode *out = iter->second->getOut();
            if (out == nullptr || out->getSpace()->getType() != IPTR_PROCESSOR) continue;
            ArgumentBytes &bytes = written[iter->second->getAddr()];
            bytes |= argumentBytes(handle, out);
            if ((bytes & floats[0]).any() && (bytes & floats[1]).any()) facts.writesPair = true;
        }
        for (auto iter = scratch.beginOpAll(); !facts.unknown && iter != scratch.endOpAll(); ++iter) {
            const PcodeOp *op = iter->second;
            const Varnode *out = op->getOut();
            if (out != nullptr && out->getSpace()->getType() == IPTR_PROCESSOR) {
                VarnodeData data;
                data.space = out->getSpace();
                data.offset = out->getOffset();
                data.size = uint4(out->getSize());
                facts.own.push_back(data);
            }
            switch (op->code()) {
            case CPUI_CALL: {
                Address target = callTarget(scratch, op);
                if (target.getSpace() != code) {
                    facts.unknown = true;
                    break;
                }
                facts.calls.push_back(target.getOffset());
                if (jumpCall(scratch, op)) facts.jumped.push_back(target.getOffset());
                break;
            }
            case CPUI_CALLIND:
            case CPUI_BRANCHIND:
                facts.unknown = true;
                break;
            case CPUI_CALLOTHER:
                facts.unknown = unknownUserOp(arch, op);
                break;
            case CPUI_BRANCH:
            case CPUI_CBRANCH: {
                // A tail call, conditional ones too: `cmp r0, #0; bne.w other; ...`.
                const Varnode *target = op->getIn(0);
                if (target->getSpace() == code && target->getAddr() != start
                    && global->queryFunction(target->getAddr()) != nullptr) {
                    facts.foreign = true;
                    facts.tails.push_back(target->getOffset());
                }
                break;
            }
            default:
                break;
            }
            // Flow that reaches another function's entry by any path (a fall-through into it, say).
            if (op->getAddr() != start && op->getAddr().getSpace() == code
                && global->queryFunction(op->getAddr()) != nullptr)
                facts.foreign = true;
        }
    } catch (const rampage::FlowTooLarge &) {
        facts.unknown = facts.undecoded = true;
        facts.operations = std::numeric_limits<size_t>::max();
        facts.reads.set();
    } catch (const LowlevelError &) {
        facts.unknown = facts.undecoded = true;
    }
    std::vector<uintb> reached(facts.calls);
    reached.insert(reached.end(), facts.tails.begin(), facts.tails.end());
    for (uintb target : reached)
        if (target != entry && std::find(facts.callees.begin(), facts.callees.end(), target) == facts.callees.end())
            facts.callees.push_back(target);
    return handle->flowFacts.emplace(entry, std::move(facts)).first->second;
}

// How many functions, one calling the next, are searched for the one that reads a double they pass on.
constexpr int4 passedDoubleDepth = 4;

// The doubles the function at `entry` takes in pairs of float registers: those it reads (FlowFacts::wide), and those it
// passes on, in the registers it got them in, to a function that takes them. `depth` more functions are looked at.
const std::set<std::pair<const AddrSpace *, uintb>> &doublesTaken(Handle *handle, uintb entry, int4 depth) {
    const auto key = std::make_pair(entry, depth);
    auto known = handle->doublesTaken.find(key);
    if (known != handle->doublesTaken.end()) return known->second;
    std::set<std::pair<const AddrSpace *, uintb>> taken;
    if (handle->arch->backedCode(entry)) {
        const FlowFacts &facts = flowFacts(handle, entry);
        taken = facts.wide;
        const std::map<uintb, ArgumentBytes> passed = facts.passed;
        const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
        for (const auto &[callee, bytes] : passed)
            for (size_t i = 0; depth > 0 && i + 1 < floats.size(); i += 2)
                if (((floats[i] | floats[i + 1]) & ~bytes).none()
                    && doublesTaken(handle, callee, depth - 1).count(handle->floatStorage[i]) != 0)
                    taken.insert(handle->floatStorage[i]);
    }
    return handle->doublesTaken.emplace(key, std::move(taken)).first->second;
}

// MemArchitecture::doubleInputs for the function at `entry`, where the conventions have no register for a double. Of
// its own, those it only passes on are left out: that they are arguments is inferred (addMissingArguments), and shown
// so.
std::map<uintb, std::set<std::pair<const AddrSpace *, uintb>>> doubleInputs(Handle *handle, uintb entry) {
    std::map<uintb, std::set<std::pair<const AddrSpace *, uintb>>> inputs;
    const FlowFacts &facts = flowFacts(handle, entry);
    const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
    if (floats.empty() || floats[0].count() != 4) return inputs;
    for (uintb callee : facts.callees) {
        const auto &taken = doublesTaken(handle, callee, passedDoubleDepth);
        if (!taken.empty()) inputs[callee] = taken;
    }
    inputs[entry] = facts.wide;
    return inputs;
}

// How many functions, one calling the next, are searched for a double by oneFloatResult.
constexpr size_t floatResultCalls = 4;

// Whether neither the function at `entry` nor any it calls, so none whose result it may return, writes the first two
// float registers as one. False where that is not known.
bool oneFloatResult(Handle *handle, uintb entry, size_t depth, std::map<uintb, bool> &known) {
    auto found = known.find(entry);
    if (found != known.end()) return found->second;
    const Funcdata *function = handle->arch->symboltab->getGlobalScope()->queryFunction(
        Address(handle->arch->getDefaultCodeSpace(), entry));
    if (function != nullptr && function->getFuncProto().isOutputLocked()
        && !handle->arch->derivedCalleePrototype(function->getAddress()))
        return known[entry] = function->getFuncProto().getOutputType()->getSize() <= 4;
    if (depth > floatResultCalls || !handle->arch->backedCode(entry)) return false;
    const FlowFacts &facts = flowFacts(handle, entry);
    if (facts.undecoded || facts.writesPair) return known[entry] = false;
    known[entry] = false;  // One that calls itself is not followed
    const std::vector<uintb> callees = facts.callees;
    return known[entry] = std::all_of(callees.begin(), callees.end(), [&](uintb callee) {
        return oneFloatResult(handle, callee, depth + 1, known);
    });
}

// Those of the function at `entry` and the ones it calls that leave no wider value in their first float register. For
// `entry` its own code alone counts: what it returns of a call's is looked at by itself.
std::set<uintb> oneFloatResults(Handle *handle, uintb entry) {
    std::set<uintb> results;
    const FlowFacts &facts = flowFacts(handle, entry);
    const std::vector<ArgumentBytes> &floats = handle->argumentOrder[1];
    if (facts.undecoded || facts.writesPair || floats.empty() || floats[0].count() != 4) return results;
    results.insert(entry);
    std::map<uintb, bool> known;
    const std::vector<uintb> callees = facts.callees;
    for (uintb callee : callees)
        if (oneFloatResult(handle, callee, 1, known)) results.insert(callee);
    return results;
}

// The registers the function at `entry` may write, itself or through its direct callees. Unknown when anything it
// reaches has an indirect call or jump, a supervisor call, undecodable or unimplemented code, or a recursive cycle;
// Limited when it reaches more than `calleeWritesBudget` functions (itself included) or calls more than
// `calleeWritesDepth` deep. Each verdict is a property of `entry` and the code it reaches alone, never of the
// function being decompiled or of what was walked before, so it is kept for the engine's life.
WritesResult calleeWrites(Handle *handle, uintb entry, std::vector<VarnodeData> &writes) {
    auto known = handle->calleeWrites.find(entry);
    if (known != handle->calleeWrites.end()) {
        writes.insert(writes.end(), known->second.begin(), known->second.end());
        return WritesResult::Known;
    }
    if (handle->unknownWrites.count(entry) != 0) return WritesResult::Unknown;
    if (handle->limitedWrites.count(entry) != 0) return WritesResult::Limited;
    // Everything it reaches, breadth first in call order, up to the budget.
    std::vector<uintb> reached{entry};
    std::set<uintb> seen{entry};
    WritesResult result = WritesResult::Known;
    for (size_t index = 0; index < reached.size() && result == WritesResult::Known; ++index) {
        const FlowFacts &facts = flowFacts(handle, reached[index]);
        if (facts.unknown) {
            result = WritesResult::Unknown;
            break;
        }
        for (uintb callee : facts.calls) {
            if (!seen.insert(callee).second) continue;
            reached.push_back(callee);
            if (reached.size() > calleeWritesBudget) {
                result = WritesResult::Limited;
                break;
            }
        }
    }
    // The longest call chain below each reached function, in calls; -1 on a cycle.
    if (result == WritesResult::Known) {
        std::map<uintb, int4> height;
        std::set<uintb> active;
        std::function<int4(uintb)> heightOf = [&](uintb node) -> int4 {
            auto done = height.find(node);
            if (done != height.end()) return done->second;
            if (!active.insert(node).second) return -1;
            int4 longest = 0;
            for (uintb callee : flowFacts(handle, node).calls) {
                int4 below = heightOf(callee);
                if (below < 0) {
                    longest = -1;
                    break;
                }
                longest = std::max(longest, below + 1);
            }
            active.erase(node);
            height[node] = longest;
            return longest;
        };
        int4 longest = heightOf(entry);
        if (longest < 0) result = WritesResult::Unknown;
        else if (longest > calleeWritesDepth) result = WritesResult::Limited;
    }
    if (result == WritesResult::Unknown) handle->unknownWrites.insert(entry);
    if (result == WritesResult::Limited) handle->limitedWrites.insert(entry);
    if (result != WritesResult::Known) return result;
    std::vector<VarnodeData> all;
    for (uintb node : reached) {
        const FlowFacts &facts = flowFacts(handle, node);
        all.insert(all.end(), facts.own.begin(), facts.own.end());
    }
    writes.insert(writes.end(), all.begin(), all.end());
    handle->calleeWrites[entry] = std::move(all);
    return result;
}

// Marks, on each direct callee of `function`, the call-clobbered general registers it never writes as unaffected.
void inferCalleeEffects(Handle *handle, Funcdata *function) {
    Architecture *arch = handle->arch;
    ProtoModel *model = arch->defaultfp;
    if (model == nullptr) return;
    std::vector<VarnodeData> clobbered;
    int4 pointer = int4(arch->types->getSizeOfPointer());
    for (auto iter = model->effectBegin(); iter != model->effectEnd(); ++iter) {
        if (iter->getType() != EffectRecord::killedbycall) continue;
        if (iter->getAddress().getSpace()->getType() != IPTR_PROCESSOR || iter->getSize() != pointer) continue;
        VarnodeData data;
        data.space = iter->getAddress().getSpace();
        data.offset = iter->getAddress().getOffset();
        data.size = uint4(iter->getSize());
        clobbered.push_back(data);
    }
    if (clobbered.empty()) return;
    Scope *global = arch->symboltab->getGlobalScope();
    for (int4 i = 0; i < function->numCalls(); ++i) {
        const FuncCallSpecs *call = function->getCallSpecs(i);
        if (call->getOp() == nullptr || call->getOp()->code() != CPUI_CALL) continue;
        const Address &target = call->getEntryAddress();
        if (target.isInvalid() || target.getSpace() != arch->getDefaultCodeSpace()) continue;
        if (handle->effectsApplied.count(target.getOffset()) != 0) continue;
        Funcdata *callee = global->queryFunction(target);
        if (callee == nullptr || callee == function || !callee->getFuncProto().hasModel()
            || callee->getFuncProto().getModelName() != model->getName())
            continue;
        std::vector<VarnodeData> writes;
        WritesResult result = calleeWrites(handle, target.getOffset(), writes);
        handle->effectsApplied.insert(target.getOffset());
        if (result != WritesResult::Known) continue;
        std::vector<EffectRecord> preserved;
        for (const VarnodeData &candidate : clobbered) {
            bool written = std::any_of(writes.begin(), writes.end(),
                [&](const VarnodeData &write) { return overlaps(candidate, write); });
            if (!written) preserved.emplace_back(candidate, EffectRecord::unaffected);
        }
        if (preserved.empty()) continue;
        rampage::overrideEffects(callee->getFuncProto(), preserved);
        handle->effectOverrides[target.getOffset()] = std::move(preserved);
    }
}

// The overrides describe calls to a function, not the function itself: a register it never writes may still be one
// of its parameters, which an unaffected input would hide. While a function is decompiled, its own overrides are
// lifted.
class OwnEffectsLifted {
    Handle *handle;
    Funcdata *function;
    const std::vector<EffectRecord> *overrides = nullptr;

public:
    OwnEffectsLifted(Handle *h, Funcdata *f) : handle(h), function(f) {
        auto found = handle->effectOverrides.find(function->getAddress().getOffset());
        if (found == handle->effectOverrides.end()) return;
        overrides = &found->second;
        rampage::clearEffectOverrides(function->getFuncProto());
    }
    ~OwnEffectsLifted() {
        if (overrides == nullptr) return;
        try {
            rampage::overrideEffects(function->getFuncProto(), *overrides);
        } catch (...) {
            handle->unsafeCleanup = true;
        }
    }
    OwnEffectsLifted(const OwnEffectsLifted &) = delete;
    OwnEffectsLifted &operator=(const OwnEffectsLifted &) = delete;
};

// Callee prototypes. With no prototype for a callee, Ghidra decides its parameters from each call site alone, and
// an argument that is the previous call's result, or a register the caller passes through untouched, reads as
// inactive: `f(g(x))` prints as `g(x); f();`. Ghidra's own analysis commits each function's recovered prototype,
// leaves first, before its callers are decompiled (Decompiler Parameter ID); this does the same within a handle.

constexpr size_t calleePrototypeBudget = 64;

std::vector<uintb> directCallees(Funcdata *function) {
    std::vector<uintb> callees;
    for (int4 i = 0; i < function->numCalls(); ++i) {
        const FuncCallSpecs *call = function->getCallSpecs(i);
        if (call->getOp() == nullptr || call->getOp()->code() != CPUI_CALL) continue;
        const Address &target = call->getEntryAddress();
        if (target.isInvalid() || target == function->getAddress()) continue;
        if (std::find(callees.begin(), callees.end(), target.getOffset()) == callees.end())
            callees.push_back(target.getOffset());
    }
    return callees;
}

// Whether `function`'s raw flow leaves nothing hidden from its own decompilation: no indirect call or jump, no
// supervisor call (it passes registers the p-code never shows: `mov r1, r0; svc #0`), no
// call outside the code space, and no branch into another function (a thunk or tail call, whose parameters are
// the target's).
bool derivableFlow(Handle *handle, Funcdata *function) {
    if (function->hasUnimplemented() || function->hasBadData() || missingCode(handle, *function)) return false;
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    Scope *global = arch->symboltab->getGlobalScope();
    for (auto iter = function->beginOpAll(); iter != function->endOpAll(); ++iter) {
        const PcodeOp *op = iter->second;
        switch (op->code()) {
        case CPUI_CALLIND:
        case CPUI_BRANCHIND:
            return false;
        case CPUI_CALLOTHER:
            if (unknownUserOp(arch, op)) return false;
            break;
        case CPUI_CALL:
            if (callTarget(*function, op).getSpace() != code) return false;
            break;
        case CPUI_BRANCH:
        case CPUI_CBRANCH: {
            // Conditional tail calls too: `cmp r0, #0; bne.w other; ...`.
            const Varnode *target = op->getIn(0);
            if (target->getSpace() == code && target->getAddr() != function->getAddress()
                && global->queryFunction(target->getAddr()) != nullptr)
                return false;
            break;
        }
        default:
            break;
        }
        // Flow that reaches another function's entry by any path (a fall-through into it, say) reads that
        // function's code as this one's. A branch into the middle of another function is not caught: Ghidra knows
        // entries, not extents.
        if (op->getAddr() != function->getAddress() && op->getAddr().getSpace() == code
            && global->queryFunction(op->getAddr()) != nullptr)
            return false;
    }
    return true;
}

// Whether `pointer` is a constant offset from the stack pointer.
bool stackAddress(const Varnode *pointer) {
    for (int4 depth = 0; depth < 8; ++depth) {
        if (pointer->isSpacebase()) return true;
        if (!pointer->isWritten()) return false;
        const PcodeOp *def = pointer->getDef();
        OpCode code = def->code();
        if (code != CPUI_COPY && code != CPUI_INT_ADD && code != CPUI_INT_SUB && code != CPUI_PTRSUB
            && code != CPUI_PTRADD)
            return false;
        if (code != CPUI_COPY && !def->getIn(1)->isConstant()) return false;
        pointer = def->getIn(0);
    }
    return false;
}

// Whether `input`'s value is only saved: stored into the stack frame, or copied to a stack slot (directly, or as the
// value an INDIRECT carries into it across a call that may read the area through `va_list`) that is never read back.
bool onlySaved(const Varnode *input) {
    std::function<bool(const Varnode *, int4)> unread = [&](const Varnode *value, int4 depth) {
        return depth < 16 && std::all_of(value->beginDescend(), value->endDescend(), [&](const PcodeOp *op) {
            return op->code() == CPUI_INDIRECT && op->getIn(0) == value && op->getOut() != nullptr
                && unread(op->getOut(), depth + 1);
        });
    };
    std::function<bool(const Varnode *, int4)> saved = [&](const Varnode *value, int4 depth) {
        return depth < 4 && std::all_of(value->beginDescend(), value->endDescend(), [&](const PcodeOp *op) {
            const Varnode *out = op->getOut();
            if (op->code() == CPUI_STORE) return op->getIn(2) == value && stackAddress(op->getIn(1));
            if (op->code() == CPUI_INDIRECT)
                return op->getIn(0) == value && out != nullptr && out->getSpace()->getType() == IPTR_SPACEBASE
                    && unread(out, 0);
            if (op->code() != CPUI_COPY || out == nullptr) return false;
            if (out->getSpace()->getType() == IPTR_SPACEBASE) return unread(out, 0);
            return out->getSpace()->getType() == IPTR_INTERNAL && saved(out, depth + 1);
        });
    };
    return saved(input, 0);
}

// Whether a function takes something on the stack though argument registers are left, where the convention passes only a
// variadic function's unnamed arguments so.
bool readsOptionalArguments(const MemArchitecture *arch, const Funcdata *function) {
    const auto &registers = arch->formatRegisters;
    if (registers.empty() || function->getFuncProto().numParams() >= int4(registers.size())) return false;
    const AddrSpace *stack = arch->getStackSpace();
    const auto above = [&](uintb offset) { return offset <= stack->getHighest() / 2; };
    for (auto iter = function->beginDef(Varnode::input); iter != function->endDef(Varnode::input); ++iter) {
        const Varnode *input = *iter;
        if (input->getSpace() == stack && above(input->getOffset()) && !input->hasNoDescend()) return true;
        if (!input->isSpacebase()) continue;
        for (auto use = input->beginDescend(); use != input->endDescend(); ++use) {  // `va_start`
            const PcodeOp *op = *use;
            if ((op->code() == CPUI_PTRSUB || op->code() == CPUI_INT_ADD) && op->getIn(1)->isConstant()
                && above(op->getIn(1)->getOffset())) return true;
        }
    }
    return false;
}

// Decompiles `function` (whose callees are all locked), then locks its inputs to the prototype that recovers,
// keeping the prototype it had before to put back. Returns the locked pieces.
PrototypePieces lockDerivedPrototype(Handle *handle, Funcdata *function) {
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    rampage::followFlow(*function, Address(code, 0), Address(code, code->getHighest()));
    if (handle->inferCalleeEffects) inferCalleeEffects(handle, function);
    freshAnalysis(handle, function);
    OwnEffectsLifted ownEffects(handle, function);
    // The lock carries the parameter types the callee's own use derives (derivedParameterType), so a caller passing
    // its own parameter through takes them. The derivation depends only on the callee, as the lock does.
    // A function with local edits decompiles differently on its own (applyLocals): types synthesized here could
    // differ from its own, and the structure name would then depend on which analysis ran first.
    rampage::TypeHintContext evidence{{}, nullptr};
    evidence.deriveParameters = handle->parameterEvidence
        && handle->localOverrides.count(function->getAddress().getOffset()) == 0;
    evidence.classes = &handle->classParameters;
    handle->arch->setInferenceHint(function, rampage::nativeInferenceHint, &evidence);
    try {
        arch->allacts.getCurrent()->reset(*function);
        arch->allacts.getCurrent()->perform(*function);
    } catch (...) {
        handle->arch->setInferenceHint(function, nullptr, nullptr);
        throw;
    }
    handle->arch->setInferenceHint(function, nullptr, nullptr);
    PrototypePieces pieces;
    function->getFuncProto().getPieces(pieces);
    // Pieces keep types, not storage: a lock lays them out again by the calling convention. Where that is not where
    // the decompilation found them (an AArch64 `x8` result pointer read as a parameter, a skipped register), the lock
    // would move a parameter, and every caller would pass a register it never set.
    // A function that does nothing (a lone `ret`: a stub, a no-op hook) says nothing about its parameters; locked to
    // none, every caller would lose the arguments it passes.
    bool empty = function->getFuncProto().numParams() == 0;
    for (auto iter = function->beginOpAlive(); empty && iter != function->endOpAlive(); ++iter)
        empty = (*iter)->code() == CPUI_RETURN;
    if (empty) {
        arch->clearAnalysis(function);
        throw LowlevelError("Derived prototype of an empty function");
    }
    std::vector<std::pair<Address, int4>> recovered;
    int4 savedOnly = 0;
    int4 pointerSize = arch->getDefaultDataSpace()->getAddrSize();
    for (int4 i = 0; i < function->getFuncProto().numParams(); ++i) {
        const ProtoParameter *param = function->getFuncProto().getParam(i);
        recovered.emplace_back(param->getAddress(), param->getSize());
        // A callee's return is never locked, so a call returning in a float register (`bl fmod`, the result in d0)
        // leaves d0 read as if unchanged since entry: a float parameter the function does not have. Only integer
        // parameters, at most a pointer wide, are locked.
        if (param->getType()->getMetatype() == TYPE_FLOAT || param->getSize() > pointerSize) {
            arch->clearAnalysis(function);
            throw LowlevelError("Derived prototype with a float or vector parameter");
        }
        // A variadic function's prologue saves every argument register to its save area (`va_start` reads it
        // through a pointer), so its decompilation takes them all as parameters, each only stored: a lock would make
        // every caller pass registers it never set. An O0 spill differs: its slot is read back.
        const Varnode *input = function->findVarnodeInput(param->getSize(), param->getAddress());
        if (input == nullptr || input->hasNoDescend()) continue;
        bool stored = onlySaved(input);
        if (stored) ++savedOnly;
    }
    if (savedOnly >= 2 || readsOptionalArguments(handle->arch, function)) {
        arch->clearAnalysis(function);
        throw LowlevelError("Derived prototype of a variadic function");
    }
    // A parameter read only by a vector copy (`movups xmm0, [rdi]`) is typed as pointing at an array of unknown
    // bytes, `xunknown1 (*)[16]`: what the copy moves, not what the parameter points at. Locked, the array would
    // outrank every caller's own evidence, so the lock points at an unknown byte instead.
    TypeFactory *types = arch->types;
    for (Datatype *&type : pieces.intypes) {
        if (type == nullptr || type->getMetatype() != TYPE_PTR) continue;
        auto *pointer = static_cast<TypePointer *>(type);
        Datatype *target = pointer->getPtrTo();
        if (target->getMetatype() != TYPE_ARRAY) continue;
        Datatype *element = static_cast<TypeArray *>(target)->getBase();
        if (element->getMetatype() != TYPE_UNKNOWN) continue;
        type = types->getTypePointer(pointer->getSize(), element, pointer->getWordSize());
    }
    arch->clearAnalysis(function);
    auto before = std::make_unique<FuncProto>();
    before->copy(function->getFuncProto());
    try {
        function->getFuncProto().setPieces(pieces);
        // Inputs only. A locked return changes how Ghidra recovers its callers' own returns: a caller that returns
        // its input on one path and a constant on another lost its return value entirely.
        function->getFuncProto().setOutputLock(false);
        const FuncProto &locked = function->getFuncProto();
        bool same = locked.numParams() == int4(recovered.size());
        for (int4 i = 0; same && i < locked.numParams(); ++i) {
            const ProtoParameter *param = locked.getParam(i);
            same = param->getAddress() == recovered[i].first && param->getSize() == recovered[i].second;
        }
        if (!same) throw LowlevelError("Derived prototype storage differs from the recovered parameters");
    } catch (...) {
        function->getScopeLocal()->clearCategory(Symbol::function_parameter);
        function->getFuncProto().copy(*before);
        throw;
    }
    handle->derivedRestore[function->getAddress().getOffset()] = std::move(before);
    return pieces;
}

// Locks `function`'s prototype to the one its own decompilation recovers, once every function it calls has a locked
// prototype. A cycle, a failed decompilation or an underivable callee leaves it as Ghidra would (unlocked). With
// vftables only (`agreedPrototype`): the budget is shared by one top-level decompilation, and every lock is put
// back before the next (resetCalleeInference).
Derivation deriveCalleePrototype(Handle *handle, Funcdata *function, std::set<uintb> &deriving, size_t &budget) {
    if (function->getFuncProto().isInputLocked()) return Derivation::Locked;
    uintb entry = function->getAddress().getOffset();
    // Analyst local overrides and type hints apply only in the function's own decompilation; locking a prototype
    // without them would contradict it.
    if (handle->underivablePrototypes.count(entry) != 0 || deriving.count(entry) != 0
        || handle->localOverrides.count(entry) != 0 || handle->typeHints.count(entry) != 0)
        return Derivation::Underivable;
    if (budget == 0) return Derivation::Limited;
    --budget;
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    Address low(code, 0);
    Address high(code, code->getHighest());
    Scope *global = arch->symboltab->getGlobalScope();
    Derivation result = Derivation::Locked;
    deriving.insert(entry);
    try {
        arch->clearAnalysis(function);
        rampage::followFlow(*function, low, high);
        std::vector<uintb> callees = directCallees(function);
        bool opaque = !derivableFlow(handle, function);
        arch->clearAnalysis(function);
        if (opaque) result = Derivation::Underivable;
        for (uintb target : callees) {
            if (result != Derivation::Locked) break;
            Funcdata *callee = global->queryFunction(Address(code, target));
            Derivation derived = callee == nullptr ? Derivation::Underivable
                                                   : deriveCalleePrototype(handle, callee, deriving, budget);
            if (derived != Derivation::Locked) {
                result = derived;
                break;
            }
        }
        if (result == Derivation::Locked) lockDerivedPrototype(handle, function);
    } catch (const ghidra::RampageDeadline &) {
        // Interrupted, not underivable: nothing is cached, so a later decompilation derives it afresh.
        arch->clearAnalysis(function);
        deriving.erase(entry);
        throw;
    } catch (const LowlevelError &) {
        arch->clearAnalysis(function);
        result = Derivation::Underivable;
    }
    deriving.erase(entry);
    if (result == Derivation::Underivable) handle->underivablePrototypes.insert(entry);
    return result;
}

// Callee prototypes without vftables (Cortex-M firmware): each verdict and lock depends only on the function it is
// about, never on the function being decompiled or on what was decompiled before, so each function is derived at
// most once per engine (Ghidra's Decompiler Parameter ID, run on demand). A function can be locked when everything
// it reaches through direct calls (itself included; analyst-locked functions neither count nor are followed) is at
// most `calleePrototypeBudget` functions with no recursive cycle, each one derivable: registered, with no analyst
// local overrides or type hints, its own flow hiding nothing and running into no other function (FlowFacts), and its
// decompilation succeeding. Its callees are locked first, leaves first.
//
// Which callees a decompilation sees locked is fixed by the function alone too (calleeView): its direct callees in
// flow order, each taken while the functions they reach together stay within the budget. That bounds the
// derivations one decompilation may need on a fresh engine. Every other derived lock among its direct callees, and
// its own, is set aside while it is decompiled (setAside), and put back before the next decompilation.

// A function's prototype is locked by the analyst (a library or applied signature), not by a derivation.
bool analystLocked(const Handle *handle, Funcdata *function) {
    uintb entry = function->getAddress().getOffset();
    return function->getFuncProto().isInputLocked() && handle->derivedRestore.count(entry) == 0
        && handle->aside.count(entry) == 0;
}

// Whether `entry` can be locked (Locked), and if not why: Underivable, or Limited (over budget). `reached` gets the
// functions it reaches that a derivation would lock, itself included.
Derivation derivationShape(Handle *handle, uintb entry, std::vector<uintb> &reached) {
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    Scope *global = arch->symboltab->getGlobalScope();
    std::vector<uintb> queue{entry};
    std::set<uintb> seen{entry};
    std::map<uintb, const std::vector<uintb> *> edges;
    reached.clear();
    for (size_t index = 0; index < queue.size(); ++index) {
        uintb node = queue[index];
        Funcdata *function = global->queryFunction(Address(code, node));
        if (function != nullptr && analystLocked(handle, function)) continue;
        // A type-hinted callee stays unlocked: its hints reach its callers' arguments only through an unlocked
        // prototype (nativeCallInferenceHint). An analyst's local edits apply only in the function's own
        // decompilation: without parameter evidence such a prototype is not derived at all; with it, the lock is
        // what its decompilation recovers without them, so an edit never takes its callers' arguments away.
        if (function == nullptr || handle->typeHints.count(node) != 0
            || (handle->localOverrides.count(node) != 0 && !handle->parameterEvidence))
            return Derivation::Underivable;
        // Its own decompilation must see everything it does (a supervisor call passes registers the p-code never
        // shows: `mov r1, r0; svc #0`). Without parameter evidence, a thunk or tail call is refused as well: it takes
        // the target's parameters, not its own. With it, the flow into the target is the function's own (its
        // decompilation follows it), and the target is one of its callees, locked first (`facts.tails`).
        const FlowFacts &facts = flowFacts(handle, node);
        if (facts.unknown || (facts.foreign && !handle->parameterEvidence)) return Derivation::Underivable;
        reached.push_back(node);
        if (reached.size() > calleePrototypeBudget) return Derivation::Limited;
        edges[node] = &facts.callees;
        for (uintb callee : facts.callees)
            if (seen.insert(callee).second) queue.push_back(callee);
    }
    std::set<uintb> done;
    std::set<uintb> active;
    std::function<bool(uintb)> acyclic = [&](uintb node) {
        if (done.count(node) != 0) return true;
        if (!active.insert(node).second) return false;
        auto out = edges.find(node);
        if (out != edges.end())
            for (uintb callee : *out->second)
                if (!acyclic(callee)) return false;
        active.erase(node);
        done.insert(node);
        return true;
    };
    return acyclic(entry) ? Derivation::Locked : Derivation::Underivable;
}

// Locks the function at `entry` if it can be (see above), its callees first; whether it is locked. Nothing may be
// set aside while it runs (relockAside).
bool deriveLocked(Handle *handle, uintb entry) {
    Architecture *arch = handle->arch;
    Funcdata *function = arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
    if (function != nullptr && analystLocked(handle, function)) return true;
    auto cached = handle->derivations.find(entry);
    if (cached != handle->derivations.end()) return cached->second == Derivation::Locked;
    std::vector<uintb> reached;
    Derivation result = derivationShape(handle, entry, reached);
    if (result == Derivation::Locked) {
        for (uintb callee : flowFacts(handle, entry).callees) {
            if (!deriveLocked(handle, callee)) {
                result = Derivation::Underivable;
                break;
            }
        }
    }
    if (result == Derivation::Locked) {
        try {
            arch->clearAnalysis(function);
            // What a caller sees while the lock is set aside is the prototype as it was before this derivation's own
            // analysis, as on an engine that never derived it.
            auto before = std::make_unique<FuncProto>();
            before->copy(function->getFuncProto());
            // Locked first, recorded after: under C++14 `map[entry] = lock(...)` may insert the key before the lock
            // throws (GCC does), leaving a piece without a restore point that setAside then trips over.
            PrototypePieces pieces = lockDerivedPrototype(handle, function);
            handle->derivedPieces[entry] = std::move(pieces);
            handle->derivedRestore[entry] = std::move(before);
        } catch (const ghidra::RampageDeadline &) {
            // Interrupted, not underivable: no verdict is cached.
            arch->clearAnalysis(function);
            throw;
        } catch (const LowlevelError &) {
            arch->clearAnalysis(function);
            result = Derivation::Underivable;
        }
    }
    handle->derivations[entry] = result;
    return result == Derivation::Locked;
}

// Puts `function`'s pre-derivation prototype back, with `lock` over it when given, and its effect overrides.
void restoreDerived(Handle *handle, Funcdata *function, const PrototypePieces *lock) {
    Architecture *arch = handle->arch;
    uintb entry = function->getAddress().getOffset();
    arch->clearAnalysis(function);
    // The lock's parameters are symbols in the function's scope; the store finds its inputs there.
    function->getScopeLocal()->clearCategory(Symbol::function_parameter);
    FuncProto &proto = function->getFuncProto();
    proto.copy(*handle->derivedRestore.at(entry));
    if (lock != nullptr) {
        proto.setPieces(*lock);
        proto.setOutputLock(false);
    }
    rampage::clearEffectOverrides(proto);
    auto effects = handle->effectOverrides.find(entry);
    if (effects != handle->effectOverrides.end()) rampage::overrideEffects(proto, effects->second);
}

// Takes the derived lock off `function` until relockAside, if it has one.
void setAside(Handle *handle, Funcdata *function) {
    uintb entry = function->getAddress().getOffset();
    if (handle->derivedPieces.count(entry) == 0 || !handle->aside.insert(entry).second) return;
    restoreDerived(handle, function, nullptr);
}

// Puts back every lock set aside. One that fails stays set aside, with those after it, for the next attempt.
void relockAside(Handle *handle) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    while (!handle->aside.empty()) {
        uintb entry = *handle->aside.begin();
        Funcdata *function = global->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
        if (function != nullptr) restoreDerived(handle, function, &handle->derivedPieces.at(entry));
        handle->aside.erase(entry);
    }
}

// The direct callees of a function being decompiled, and those of them it sees locked by derivation.
struct CalleeView {
    std::vector<uintb> callees;
    std::set<uintb> locked;
};

// Derives the callees `function` sees locked (see above): its direct callees in flow order (call specs), each that
// can be locked taken while the functions they reach together stay within the budget.
CalleeView calleeView(Handle *handle, const std::vector<uintb> &callees) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    CalleeView view{callees, {}};
    std::set<uintb> charged;
    std::vector<uintb> reached;
    for (uintb target : callees) {
        Funcdata *callee = global->queryFunction(Address(arch->getDefaultCodeSpace(), target));
        if (callee == nullptr || analystLocked(handle, callee)) continue;
        if (derivationShape(handle, target, reached) != Derivation::Locked) continue;
        size_t added = std::count_if(reached.begin(), reached.end(), [&](uintb node) { return !charged.count(node); });
        if (charged.size() + added > calleePrototypeBudget) continue;
        charged.insert(reached.begin(), reached.end());
        if (deriveLocked(handle, target)) view.locked.insert(target);
    }
    return view;
}

// Sets aside every derived lock `function` must not see: its own, and its direct callees' outside `view`.
void applyView(Handle *handle, Funcdata *function, const CalleeView &view) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    setAside(handle, function);
    for (uintb target : view.callees) {
        if (view.locked.count(target) != 0) continue;
        Funcdata *callee = global->queryFunction(Address(arch->getDefaultCodeSpace(), target));
        if (callee != nullptr) setAside(handle, callee);
    }
}

// Undoes every derived lock and effect override, and forgets every cached verdict and fact.
void resetCalleeInference(Handle *handle) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    AddrSpace *code = arch->getDefaultCodeSpace();
    for (auto &[entry, before] : handle->derivedRestore) {
        Funcdata *function = global->queryFunction(Address(code, entry));
        if (function == nullptr) continue;
        arch->clearAnalysis(function);
        // The lock's parameters are symbols in the function's scope; the store finds its inputs there.
        function->getScopeLocal()->clearCategory(Symbol::function_parameter);
        function->getFuncProto().copy(*before);
    }
    for (auto &[entry, records] : handle->effectOverrides) {
        Funcdata *function = global->queryFunction(Address(code, entry));
        if (function != nullptr) rampage::clearEffectOverrides(function->getFuncProto());
    }
    handle->derivedRestore.clear();
    handle->effectOverrides.clear();
    handle->effectsApplied.clear();
    handle->calleeWrites.clear();
    handle->unknownWrites.clear();
    handle->limitedWrites.clear();
    handle->flowFacts.clear();
    handle->doublesTaken.clear();
    handle->consumedParameters.clear();
    handle->ownResults.clear();
    handle->consumedStack.clear();
    handle->underivablePrototypes.clear();
    handle->derivations.clear();
    handle->derivedPieces.clear();
    handle->aside.clear();
}

// Derives the prototypes of `function`'s direct callees, leaving `function` cleared for a fresh flow. Without
// vftables, returns the view to apply (applyView).
CalleeView deriveCalleePrototypes(Handle *handle, Funcdata *function) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    std::vector<uintb> callees = directCallees(function);
    arch->clearAnalysis(function);
    if (handle->vtables.empty()) return calleeView(handle, callees);
    bool pending = std::any_of(callees.begin(), callees.end(), [&](uintb target) {
        Funcdata *callee = global->queryFunction(Address(arch->getDefaultCodeSpace(), target));
        return callee != nullptr && !callee->getFuncProto().isInputLocked()
            && handle->underivablePrototypes.count(target) == 0;
    });
    if (!pending) return {};
    std::set<uintb> deriving{function->getAddress().getOffset()};
    size_t budget = calleePrototypeBudget;
    for (uintb target : callees) {
        Funcdata *callee = global->queryFunction(Address(arch->getDefaultCodeSpace(), target));
        if (callee != nullptr) deriveCalleePrototype(handle, callee, deriving, budget);
    }
    return {};
}


// onlySaved, followed also where paths join and through the temporaries merging adds: a variadic function that branches
// before it reads its register save area.
bool onlySavedAcrossJoins(const Varnode *input) {
    std::set<const Varnode *> visited;
    std::function<bool(const Varnode *)> saved = [&](const Varnode *value) {
        return !visited.insert(value).second
            || std::all_of(value->beginDescend(), value->endDescend(), [&](const PcodeOp *op) {
                   if (op->code() == CPUI_STORE) return op->getIn(2) == value && stackAddress(op->getIn(1));
                   const Varnode *out = op->getOut();
                   bool carries = op->code() == CPUI_COPY || op->code() == CPUI_MULTIEQUAL
                       || (op->code() == CPUI_INDIRECT && op->getIn(0) == value);
                   return carries && out != nullptr
                       && (out->getSpace()->getType() == IPTR_INTERNAL || out->getSpace()->getType() == IPTR_SPACEBASE)
                       && saved(out);
               });
    };
    return saved(input);
}

// Arguments calls leave out. A call to a function with no locked prototype (one with float parameters, or one that
// reaches an indirect call, a cycle or too much code to be derived) gets its arguments from the call site alone, and
// Ghidra takes a register there only when the caller moves a value into it for the call: a parameter the caller passes
// on in place, or a loaded value it also stores, is dropped. The callee's own code decides instead: a register it reads
// before writing it or calling anything, and that its own decompilation keeps as a parameter, is an argument. Neither
// alone is enough: raw code also reads registers it only saves or clears, and a decompilation can show a call's float
// result as a parameter. This only adds registers to a call; it never removes one or says what else the callee takes.

// Limits on what one decompilation derives for this: functions a parameter is followed through, raw p-code
// operations of one callee decompiled for it, and of all of them together.
constexpr size_t passedFunctions = 16;
constexpr size_t consumedOperations = 8192;
constexpr size_t consumedBudget = 32768;
// The raw p-code operations of the largest function its calls' missing arguments are looked for in, and how often it is
// decompiled again for them.
constexpr size_t argumentOperations = 16384;
constexpr int4 argumentRounds = 3;

// Removes the float parameters that are halves of a double the function reads whole, where the decompiler did not make
// them one (RecoverParameters): half of a double is no value to pass.
void dropHalves(const Handle *handle, const FlowFacts &facts, std::vector<VarnodeData> &parameters) {
    for (const auto &[space, offset] : facts.wide) {
        auto half = [&, space = space, offset = offset](const VarnodeData &storage) {
            return storage.size == 4 && storage.space == space && storage.offset >= offset
                && storage.offset < offset + 8;
        };
        parameters.erase(std::remove_if(parameters.begin(), parameters.end(), half), parameters.end());
    }
}

// Whether `function`, decompiled, uses `input` on every path from its entry to an end.
bool alwaysUsed(const Funcdata *function, const Varnode *input) {
    std::set<const BlockBasic *> uses;
    for (auto op = input->beginDescend(); op != input->endDescend(); ++op)
        if (!(*op)->isMarker()) uses.insert((*op)->getParent());
    const BlockGraph &blocks = function->getBasicBlocks();
    if (blocks.getSize() == 0) return false;
    std::set<const FlowBlock *> visited;
    std::vector<const FlowBlock *> pending{blocks.getStartBlock()};
    while (!pending.empty()) {
        const FlowBlock *block = pending.back();
        pending.pop_back();
        if (!visited.insert(block).second || uses.count(static_cast<const BlockBasic *>(block)) != 0) continue;
        if (block->sizeOut() == 0) return false;
        for (int4 i = 0; i < block->sizeOut(); ++i) pending.push_back(block->getOut(i));
    }
    return !uses.empty();
}

const std::vector<VarnodeData> &consumedParameters(Handle *handle, uintb entry);

// How many functions, one jumping to the next, the result of a jump is looked for through, and the raw p-code
// operations of the largest one decompiled for it.
constexpr size_t jumpedFunctions = 16;
constexpr size_t resultOperations = 16384;

// Whether the functions reached from `entry` by jumps alone are few and none leads back to one before it: only then is
// what each returns the same whichever of them is asked about first.
bool jumpsEnd(Handle *handle, uintb entry, std::set<uintb> &above, size_t &budget) {
    if (budget == 0 || !above.insert(entry).second) return false;
    --budget;
    const std::vector<uintb> jumped = flowFacts(handle, entry).jumped;
    for (uintb target : jumped)
        if (!jumpsEnd(handle, target, above, budget)) return false;
    above.erase(entry);
    return true;
}

// Where the function at `entry` returns a value: as its given prototype says, else as its own decompilation shows.
// False where it returns none, or that is not known (tooLargeForResult).
bool ownResult(Handle *handle, uintb entry, VarnodeData &storage) {
    Architecture *arch = handle->arch;
    Funcdata *function =
        arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
    if (function == nullptr || function->getFuncProto().isNoReturn()) return false;
    if (function->getFuncProto().isOutputLocked()) return resultStorage(function->getFuncProto(), storage);
    std::set<uintb> above;
    size_t budget = jumpedFunctions;
    if (flowFacts(handle, entry).operations > resultOperations || !jumpsEnd(handle, entry, above, budget)) return false;
    consumedParameters(handle, entry);
    auto found = handle->ownResults.find(entry);
    if (found == handle->ownResults.end()) return false;
    storage = found->second;
    return true;
}

// Whether what the function at `entry` returns depends on one, reached from it by jumps alone, too large to be
// decompiled for its result (ownResult).
bool tooLargeForResult(Handle *handle, uintb entry) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    std::set<uintb> visited{entry};
    std::vector<uintb> pending{entry};
    while (!pending.empty() && visited.size() <= jumpedFunctions) {
        const std::vector<uintb> jumped = flowFacts(handle, pending.back()).jumped;
        pending.pop_back();
        for (uintb target : jumped) {
            const Funcdata *function = global->queryFunction(Address(arch->getDefaultCodeSpace(), target));
            if (function == nullptr || function->getFuncProto().isNoReturn()
                || function->getFuncProto().isOutputLocked() || !visited.insert(target).second)
                continue;
            if (flowFacts(handle, target).operations > resultOperations) return true;
            pending.push_back(target);
        }
    }
    return false;
}

// The results of the functions the one at `entry` calls by a jump, which are its own. Takes derived locks off
// (relockAside) and clears the analysis of the functions it looks at.
std::map<uintb, VarnodeData> jumpResults(Handle *handle, uintb entry) {
    std::map<uintb, VarnodeData> results;
    const std::vector<uintb> jumped = flowFacts(handle, entry).jumped;
    for (uintb target : jumped) {
        VarnodeData storage;
        if (target != entry && ownResult(handle, target, storage)) results[target] = storage;
    }
    return results;
}

// Keeps what is found of the indirect jumps of the function at `entry` to one decompilation of it: what other
// functions' C takes from its code (flowFacts) must not depend on whether it was decompiled before.
struct ResolvedJumpsScope {
    MemArchitecture *arch;
    Address entry;
    ResolvedJumpsScope(MemArchitecture *arch, uintb entry) : arch(arch), entry(arch->getDefaultCodeSpace(), entry) {
        arch->resolvedJumps.erase(this->entry);
    }
    ~ResolvedJumpsScope() { arch->resolvedJumps.erase(entry); }
};

// Lets the function at `entry`, and no other, see `results` and its doubleInputs while in scope.
struct CallerFactsScope {
    MemArchitecture *arch;
    std::map<uintb, VarnodeData> results;
    uintb wanted;
    std::map<uintb, std::set<std::pair<const AddrSpace *, uintb>>> doubles;
    CallerFactsScope(Handle *handle, uintb entry, const std::map<uintb, VarnodeData> &now)
        : arch(handle->arch), results(arch->jumpResults), wanted(arch->jumpResultsWanted),
          doubles(doubleInputs(handle, entry)) {
        arch->jumpResults = now;
        arch->jumpResultsWanted = entry;
        arch->doubleInputs.swap(doubles);
    }
    ~CallerFactsScope() {
        arch->jumpResults.swap(results);
        arch->jumpResultsWanted = wanted;
        arch->doubleInputs.swap(doubles);
    }
};

// The parameters in registers the function at `entry` reads itself, by the two tests above. A property of its own
// code: no derived lock on it or its callees is seen while it is decompiled, so it is kept for the engine's life.
// `relockAside` puts the locks back.
const std::vector<VarnodeData> &consumedParameters(Handle *handle, uintb entry) {
    auto known = handle->consumedParameters.find(entry);
    if (known != handle->consumedParameters.end()) return known->second;
    const std::map<uintb, VarnodeData> results = jumpResults(handle, entry);
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    Scope *global = arch->symboltab->getGlobalScope();
    Funcdata *function = global->queryFunction(Address(code, entry));
    std::vector<VarnodeData> consumed;
    std::vector<std::pair<VarnodeData, bool>> stack;
    const FlowFacts &facts = flowFacts(handle, entry);
    if (function != nullptr && !facts.undecoded) {
        setAside(handle, function);
        for (uintb target : facts.callees) {
            Funcdata *callee = global->queryFunction(Address(code, target));
            if (callee != nullptr) setAside(handle, callee);
        }
        CallerFactsScope wanted(handle, entry, results);
        ResolvedJumpsScope resolved(handle->arch, entry);
        try {
            arch->clearAnalysis(function);
            rampage::followFlow(*function, Address(code, 0), Address(code, code->getHighest()));
            if (handle->inferCalleeEffects) inferCalleeEffects(handle, function);
            freshAnalysis(handle, function);
            OwnEffectsLifted ownEffects(handle, function);
            arch->allacts.getCurrent()->reset(*function);
            arch->allacts.getCurrent()->perform(*function);
            auto take = [&](const Address &address, int4 size) {
                VarnodeData storage;
                storage.space = address.getSpace();
                storage.offset = address.getOffset();
                storage.size = uint4(size);
                const Varnode *input = function->findVarnodeInput(size, address);
                if (input == nullptr || input->hasNoDescend() || onlySavedAcrossJoins(input)) return;
                if ((argumentBytes(handle, storage) & facts.reads).any()) consumed.push_back(storage);
            };
            const FuncProto &proto = function->getFuncProto();
            for (int4 i = 0; i < proto.numParams(); ++i) {
                const ProtoParameter *param = proto.getParam(i);
                const Address &address = param->getAddress();
                if (address.getSpace()->getType() == IPTR_PROCESSOR) take(address, param->getSize());
                if (address.getSpace()->getType() != IPTR_SPACEBASE) continue;
                const Varnode *input = function->findVarnodeInput(param->getSize(), address);
                if (input == nullptr || onlySavedAcrossJoins(input)) continue;
                stack.push_back({{address.getSpace(), address.getOffset(), uint4(param->getSize())},
                    alwaysUsed(function, input)});
            }
            dropHalves(handle, facts, consumed);
            handle->consumedStack[entry] = std::move(stack);
            VarnodeData result;
            if (resultStorage(proto, result)) handle->ownResults[entry] = result;
        } catch (const ghidra::RampageDeadline &) {
            arch->clearAnalysis(function);
            throw;
        } catch (const LowlevelError &) {
            consumed.clear();
        }
        arch->clearAnalysis(function);
    }
    return handle->consumedParameters.emplace(entry, std::move(consumed)).first->second;
}

// The storage of the parameters in registers of a function whose prototype is given.
std::vector<VarnodeData> givenParameters(const Funcdata *function) {
    std::vector<VarnodeData> given;
    const FuncProto &proto = function->getFuncProto();
    for (int4 i = 0; i < proto.numParams(); ++i) {
        VarnodeData storage;
        storage.space = proto.getParam(i)->getAddress().getSpace();
        storage.offset = proto.getParam(i)->getAddress().getOffset();
        storage.size = uint4(proto.getParam(i)->getSize());
        if (storage.space->getType() == IPTR_PROCESSOR) given.push_back(storage);
    }
    return given;
}

// Whether the function at `entry` uses the argument register bytes `wanted` whichever way it runs: on every path it
// reads them itself, as a parameter, or is a call away from a function that does.
bool alwaysConsumes(Handle *handle, uintb entry, const ArgumentBytes &wanted, std::set<uintb> &visited) {
    if (!visited.insert(entry).second || visited.size() > passedFunctions) return false;
    MemArchitecture *arch = handle->arch;
    Funcdata *function = arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), entry));
    auto within = [&](const std::vector<VarnodeData> &storages) {
        return std::any_of(storages.begin(), storages.end(), [&](const VarnodeData &storage) {
            return (wanted & ~argumentBytes(handle, storage)).none();
        });
    };
    if (function == nullptr) return false;
    if (analystLocked(handle, function)) return within(givenParameters(function));
    if (!arch->backedCode(entry)) return false;
    const FlowFacts &facts = flowFacts(handle, entry);
    if (facts.undecoded) return false;
    bool used = false;
    if ((facts.reads & wanted).any()) {
        auto known = handle->consumedParameters.find(entry);
        if (handle->consumedAsked.count(entry) == 0 || known == handle->consumedParameters.end()
            || !within(known->second))
            return false;
        used = true;
    }
    for (const auto &[target, bytes] : facts.unread) {
        if ((bytes & wanted).none()) continue;
        if (target == noCallee || !alwaysConsumes(handle, target, wanted, visited)) return false;
        used = true;
    }
    return used;
}

// The registers among `missing` that a call to `entry` passes: those it reads itself, and those it leaves alone up to
// a call to a function that takes them, followed breadth first. `limited` tells that a function reading one of them was
// too large to be decompiled for it.
std::vector<rampage::ConsumedArgument> consumedThrough(Handle *handle, uintb entry, const ArgumentBytes &missing,
                                                      size_t &budget, bool &limited) {
    MemArchitecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    std::map<uintb, ArgumentBytes> reached{{entry, missing}};
    std::vector<uintb> queue{entry};
    std::vector<VarnodeData> found;
    ArgumentBytes taken;
    auto add = [&](const std::vector<VarnodeData> &storages, const ArgumentBytes &wanted) {
        for (const VarnodeData &storage : storages) {
            ArgumentBytes bytes = argumentBytes(handle, storage);
            if (bytes.none() || (bytes & wanted) != bytes || (bytes & taken).any()) continue;
            taken |= bytes;
            found.push_back(storage);
        }
    };
    for (size_t index = 0; index < queue.size() && index < passedFunctions; ++index) {
        uintb node = queue[index];
        ArgumentBytes wanted = reached[node];
        Funcdata *function = global->queryFunction(Address(arch->getDefaultCodeSpace(), node));
        if (function == nullptr) continue;
        if (analystLocked(handle, function)) {
            add(givenParameters(function), wanted);
            continue;
        }
        if (!arch->backedCode(node)) continue;
        const FlowFacts &facts = flowFacts(handle, node);
        if ((facts.reads & wanted).any()) {
            if (facts.operations <= consumedOperations
                && (facts.operations <= budget || handle->consumedAsked.count(node) != 0)) {
                if (handle->consumedAsked.insert(node).second) budget -= facts.operations;
                add(consumedParameters(handle, node), wanted);
            } else {
                limited = true;
            }
        }
        for (const auto &[target, held] : facts.passed) {
            ArgumentBytes through = held & wanted;
            if (through.none() || target == entry) continue;
            auto known = reached.emplace(target, ArgumentBytes());
            if (known.second) queue.push_back(target);
            known.first->second |= through;
        }
    }
    std::vector<rampage::ConsumedArgument> consumed;
    for (const VarnodeData &storage : found) {
        std::set<uintb> visited;
        consumed.push_back({storage, true, alwaysConsumes(handle, entry, argumentBytes(handle, storage), visited)});
    }
    return consumed;
}

// Whether `value` is, on some path, no parameter of `function` and nothing it computes, but what a call or the entry
// left in a register.
bool leftoverValue(const Funcdata *function, const Varnode *value) {
    std::set<const Varnode *> visited;
    std::vector<const Varnode *> pending{value};
    while (!pending.empty()) {
        const Varnode *current = pending.back();
        pending.pop_back();
        if (!visited.insert(current).second) continue;
        if (current->isInput()) {
            // A global variable's value is none, though Ghidra has it as an input too.
            if (current->getSpace()->getType() != IPTR_PROCESSOR || current->isPersist()) continue;
            const FuncProto &proto = function->getFuncProto();
            bool parameter = false;
            for (int4 i = 0; i < proto.numParams() && !parameter; ++i) {
                const ProtoParameter *param = proto.getParam(i);
                parameter = current->getAddr().containedBy(current->getSize(), param->getAddress(), param->getSize());
            }
            if (!parameter) return true;
            continue;
        }
        if (!current->isWritten()) continue;
        const PcodeOp *def = current->getDef();
        switch (def->code()) {
        case CPUI_INDIRECT:
            if (def->isIndirectCreation()) return true;
            pending.push_back(def->getIn(0));
            break;
        case CPUI_SUBPIECE: {
            const Varnode *half = rampage::writtenHalf(const_cast<Varnode *>(current));
            pending.push_back(half == current ? def->getIn(0) : half);
            break;
        }
        case CPUI_COPY:
        case CPUI_CAST:
        case CPUI_INT_ZEXT:
        case CPUI_INT_SEXT:
            pending.push_back(def->getIn(0));
            break;
        case CPUI_MULTIEQUAL:
        case CPUI_PIECE:
            for (int4 i = 0; i < def->numInput(); ++i) pending.push_back(def->getIn(i));
            break;
        default:
            break;
        }
    }
    return false;
}

ArgumentValue argumentValue(const Varnode *value) {
    for (int4 depth = 0; depth < 16 && value->isWritten(); ++depth) {
        const PcodeOp *def = value->getDef();
        if (def->code() != CPUI_COPY && def->code() != CPUI_CAST) break;
        value = def->getIn(0);
    }
    ArgumentValue result;
    result.held = value->isWritten() && value->getDef()->code() == CPUI_INDIRECT
        && value->getSpace()->getType() == IPTR_SPACEBASE;
    if (value->isConstant()) result.kind = ArgumentValue::Kind::Constant;
    else if (value->isInput()) result.kind = ArgumentValue::Kind::Input;
    else return result;
    result.space = value->isConstant() ? nullptr : value->getSpace();
    result.offset = value->getOffset();
    return result;
}

ArgumentBytes givenBytes(const Handle *handle, const CallRecord &call) {
    ArgumentBytes given;
    for (const VarnodeData &storage : call.arguments) given |= argumentBytes(handle, storage);
    return given;
}

bool onStack(const VarnodeData &storage) { return storage.space->getType() == IPTR_SPACEBASE; }

// Whether `call` passes an argument in `storage`, on the stack, or in a part of it.
bool givenOnStack(const CallRecord &call, const VarnodeData &storage) {
    return std::any_of(call.arguments.begin(), call.arguments.end(),
        [&](const VarnodeData &argument) { return overlaps(argument, storage); });
}

// Whether the first decompilation's `call` lacks the argument `storage`, or a part of it.
bool addedArgument(const Handle *handle, const CallRecord &call, const VarnodeData &storage) {
    if (onStack(storage)) return !givenOnStack(call, storage);
    return (argumentBytes(handle, storage) & ~givenBytes(handle, call)).any();
}

// Whether what a call finds at the bottom of the caller's frame was put there for it, as far as the caller's code tells:
// a constant, a result, or what the caller was given on the stack itself. A register stored as the caller was entered
// with it may only be saved, and what an earlier call or another path may have changed is a local.
bool madeForStack(const Varnode *value) {
    while (value->isWritten() && value->getDef()->code() == CPUI_COPY) value = value->getDef()->getIn(0);
    if (value->isWritten()) return !value->getDef()->isMarker();
    return value->isConstant() || (value->isInput() && value->getSpace()->getType() == IPTR_SPACEBASE);
}

// Whether the function that `call` calls, in the second decompilation, reads every word of what Ghidra found at `trial`
// on the stack as a parameter: whichever way it runs, or on some path a value made for the call (a variadic function
// may read there what only some calls pass).
bool calleeReadsStack(const Handle *handle, const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) {
    const Address &address = trial.getAddress();
    const VarnodeData storage{address.getSpace(), address.getOffset(), uint4(trial.getSize())};
    auto first = handle->firstCalls.find(call.getOp()->getAddr().getOffset());
    if (first == handle->firstCalls.end()) return false;
    auto read = handle->consumedStack.find(first->second.target);
    if (read == handle->consumedStack.end() || handle->consumedAsked.count(first->second.target) == 0) return false;
    const bool made = madeForStack(call.getOp()->getIn(trial.getSlot()));
    const uint4 width = uint4(storage.space->getAddrSize());
    for (uintb word = storage.offset - storage.offset % width; word < storage.offset + storage.size; word += width) {
        const VarnodeData slot{storage.space, word, width};
        if (std::none_of(read->second.begin(), read->second.end(), [&](const std::pair<VarnodeData, bool> &parameter) {
                return overlaps(parameter.first, slot) && (parameter.second || made);
            }))
            return false;
    }
    return true;
}

// Whether a call in the second decompilation passes what Ghidra found at `trial` on the stack. Once a call fills every
// argument register Ghidra takes whatever lies at the bottom of the caller's frame for more, such as a local. So one
// the first decompilation did not have needs a callee that reads it (calleeReadsStack).
bool passesOnStack(const Handle *handle, const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) {
    const Address &address = trial.getAddress();
    const VarnodeData storage{address.getSpace(), address.getOffset(), uint4(trial.getSize())};
    auto first = handle->firstCalls.find(call.getOp()->getAddr().getOffset());
    return first == handle->firstCalls.end() || givenOnStack(first->second, storage)
        || calleeReadsStack(handle, call, trial);
}

// The argument registers the function was entered with that the values `pending` are made from.
ArgumentBytes argumentSources(const Handle *handle, std::vector<const Varnode *> pending) {
    ArgumentBytes sources;
    std::set<const Varnode *> visited;
    while (!pending.empty()) {
        const Varnode *current = pending.back();
        pending.pop_back();
        if (!visited.insert(current).second) continue;
        if (current->isInput()) sources |= argumentBytes(handle, current);
        if (!current->isWritten()) continue;
        for (int4 i = 0; i < current->getDef()->numInput(); ++i) pending.push_back(current->getDef()->getIn(i));
    }
    return sources;
}

// Records the direct calls of `function`, just decompiled, that got their arguments from the call site (CallRecord).
void recordCalls(Handle *handle, const Funcdata *function) {
    handle->calls.clear();
    handle->parameters.reset();
    // The arguments the first decompilation did not have, while the second one is under way.
    std::vector<const Varnode *> added;
    indexArgumentBytes(handle);
    for (const VarnodeData &storage : givenParameters(function)) handle->parameters |= argumentBytes(handle, storage);
    AddrSpace *code = handle->arch->getDefaultCodeSpace();
    for (int4 i = 0; i < function->numCalls(); ++i) {
        const FuncCallSpecs *call = function->getCallSpecs(i);
        const PcodeOp *op = call->getOp();
        const Address &target = call->getEntryAddress();
        if (op == nullptr) continue;
        CallRecord record;
        record.target = noCallee;
        record.resultUsed = op->getOut() != nullptr && !op->getOut()->hasNoDescend();
        if (op->code() == CPUI_CALL && !target.isInvalid() && target.getSpace() == code
            && target != function->getAddress() && !call->isInputLocked() && !call->isDotdotdot())
            record.target = target.getOffset();
        record.arguments = rampage::recoveredArguments(*call);
        auto first = handle->firstCalls.find(op->getAddr().getOffset());
        if (int4(record.arguments.size()) == op->numInput() - 1)
            for (int4 slot = 1; slot < op->numInput(); ++slot) {
                record.leftover.push_back(leftoverValue(function, op->getIn(slot)));
                record.values.push_back(argumentValue(op->getIn(slot)));
                if (first != handle->firstCalls.end()
                    && addedArgument(handle, first->second, record.arguments[size_t(slot) - 1]))
                    added.push_back(op->getIn(slot));
            }
        else
            record.leftover.assign(record.arguments.size(), false);
        handle->calls[op->getAddr().getOffset()] = std::move(record);
    }
    handle->addedSources = argumentSources(handle, std::move(added));
}

// Comments that name the parameters a call to `target` leaves out before a later argument, which would else read as one
// of them, by argument; none where there is nothing to say. Which registers the callee reads as parameters is known
// (MemArchitecture::consumed), what the caller passes in them is not: Ghidra finds no value, or compareCalls refused it.
std::vector<std::string> leftOutBefore(const Handle *handle, uintb target, const std::vector<VarnodeData> &arguments) {
    std::vector<std::string> before(arguments.size());
    auto consumed = handle->arch->consumed.find(target);
    if (consumed == handle->arch->consumed.end()) return before;
    ArgumentBytes read, given;
    for (const auto &argument : consumed->second) read |= argumentBytes(handle, argument.storage);
    for (const VarnodeData &argument : arguments) given |= argumentBytes(handle, argument);
    std::vector<std::string> names(arguments.size());
    for (size_t rank = 0; rank < handle->argumentList.size(); ++rank) {
        const auto &[bytes, name] = handle->argumentList[rank];
        if ((bytes & read).none() || (bytes & given).any()) continue;
        for (size_t i = 0; i < arguments.size(); ++i) {
            // What is in no register comes last, on the stack.
            const ArgumentBytes held = argumentBytes(handle, arguments[i]);
            size_t at = 0;
            while (at < handle->argumentList.size() && (handle->argumentList[at].first & held).none()) ++at;
            if (at < rank) continue;
            names[i] += (names[i].empty() ? "" : ", ") + name;
            break;
        }
    }
    for (size_t i = 0; i < names.size(); ++i)
        if (!names[i].empty()) before[i] = "/* " + names[i] + " left out */";
    return before;
}

// The comments a direct call of the second decompilation (addMissingArguments) prints: what leftOutBefore says, and
// `inferred` after each argument the first one did not have, which only the callee's code tells.
void commentArguments(const Handle *handle, const ghidra::FuncCallSpecs &call, std::vector<std::string> &before,
                      std::vector<std::string> &after) {
    auto first = handle->firstCalls.find(call.getOp()->getAddr().getOffset());
    if (first == handle->firstCalls.end() || first->second.target == noCallee || call.isInputLocked()) return;
    const std::vector<VarnodeData> arguments = rampage::recoveredArguments(call);
    // An argument split or dropped since: not known which is which.
    if (arguments.size() != after.size()) {
        for (const VarnodeData &argument : arguments)
            if (addedArgument(handle, first->second, argument)) after.back() = "/* arguments inferred */";
        return;
    }
    before = leftOutBefore(handle, first->second.target, arguments);
    for (size_t i = 0; i < arguments.size(); ++i)
        if (addedArgument(handle, first->second, arguments[i])) after[i] = "/* inferred */";
}

// The registers calls leave out though their callee may take them, by callee.
std::map<uintb, ArgumentBytes> leftOut(Handle *handle) {
    indexArgumentBytes(handle);
    std::map<uintb, ArgumentBytes> missing;
    for (const auto &[site, call] : handle->calls)
        if (call.target != noCallee) missing[call.target] |= ~givenBytes(handle, call);
    return missing;
}

// Finds the arguments the calls of the function just decompiled leave out (MemArchitecture::consumed). The function's
// analysis is gone after, and derived locks may be set aside.
void missingArguments(Handle *handle, const std::map<uintb, ArgumentBytes> &missing, bool &limited) {
    size_t budget = consumedBudget;
    handle->consumedAsked.clear();
    // Installed only once complete: a callee decompiled here must not see them.
    std::map<uintb, std::vector<rampage::ConsumedArgument>> consumed;
    for (const auto &[target, bytes] : missing) {
        auto found = consumedThrough(handle, target, bytes, budget, limited);
        if (!found.empty()) consumed[target] = std::move(found);
    }
    handle->arch->consumed = std::move(consumed);
}

// What a call passes with what it left out: that, and the arguments it had, which Ghidra must be told as well. It looks
// at registers in the ranges the function uses them in (`d0`) and takes one for no argument where it overlaps another,
// so `s0` is forgotten once `s1` is known. Empty where nothing was left out.
std::vector<rampage::ConsumedArgument> callArguments(const Handle *handle, const CallRecord &call) {
    std::vector<rampage::ConsumedArgument> arguments;
    auto consumed = handle->arch->consumed.find(call.target);
    if (call.target == noCallee || consumed == handle->arch->consumed.end()) return arguments;
    const ArgumentBytes given = givenBytes(handle, call);
    for (const auto &argument : consumed->second) {
        const ArgumentBytes bytes = argumentBytes(handle, argument.storage);
        if ((bytes & given).none()) arguments.push_back(argument);
    }
    if (arguments.empty()) return arguments;
    // One that holds a value of the caller's is an argument again, whatever else the value turns out to be used for.
    for (size_t i = 0; i < call.arguments.size(); ++i)
        if (call.arguments[i].space->getType() == IPTR_PROCESSOR)
            arguments.push_back({call.arguments[i], !call.leftover[i], !call.leftover[i]});
    return arguments;
}

// Whether the argument `now` holds what the first decompilation's `old` does.
bool sameArgument(const Handle *handle, const VarnodeData &old, const ArgumentValue &oldValue, const VarnodeData &now,
                  const ArgumentValue &value) {
    using Kind = ArgumentValue::Kind;
    if (oldValue.kind != value.kind) return false;
    if (value.kind == Kind::Computed) return true;
    if (value.kind == Kind::Input)
        return value.space == oldValue.space && value.offset - now.offset == oldValue.offset - old.offset;
    return old.size == now.size && old.offset == now.offset && oldValue.offset == value.offset;
}

// Whether the argument on the stack `old` had is an earlier call's, which takes it now and did not before: the caller
// stores each call's own, and this one still lay there.
bool anothersArgument(const Handle *handle, const std::map<uintb, CallRecord> &before, const CallRecord &old,
                      size_t index) {
    if (index >= old.values.size() || !old.values[index].held) return false;
    return std::any_of(handle->calls.begin(), handle->calls.end(), [&](const std::pair<const uintb, CallRecord> &call) {
        auto first = before.find(call.first);
        return first != before.end() && givenOnStack(call.second, old.arguments[index])
            && !givenOnStack(first->second, old.arguments[index]);
    });
}

// How the pass with added arguments compares with the pass without. `wrong` are the calls (by address) it got wrong:
// one that lost an argument or passes another value in it; one with an added value no parameter or computation of the
// caller stands for; one with an added register the callee was not seen to read, which Ghidra fills in to keep the
// order (an alignment hole, a parameter not used): what the caller last kept there says nothing. `kept` is false where
// a call is gone or lost its result; `invented` is true where the function got a parameter no added argument is made
// from; `added` is true where an argument was, or the place of one left out has a comment.
struct Comparison {
    std::set<uintb> wrong;
    bool kept = true, invented = false, added = false;
};

Comparison compareCalls(Handle *handle, const std::map<uintb, CallRecord> &before, const ArgumentBytes &parameters) {
    Comparison result;
    for (const auto &[site, old] : before) {
        auto found = handle->calls.find(site);
        if (found == handle->calls.end()) {
            result.kept = false;
            return result;
        }
        const CallRecord &call = found->second;
        result.kept &= call.resultUsed || !old.resultUsed;
        ArgumentBytes had = givenBytes(handle, old);
        ArgumentBytes evidence;
        auto consumed = handle->arch->consumed.find(call.target);
        if (consumed != handle->arch->consumed.end())
            for (const auto &argument : consumed->second) evidence |= argumentBytes(handle, argument.storage);
        // The first register is one of a later one's fellow parameters, never an alignment hole (but where a float
        // took its turn, on MIPS): that the callee leaves it for a call through a pointer is enough.
        const auto &order = handle->argumentOrder;
        if (evidence.any() && !order[0].empty()) {
            const FlowFacts &facts = flowFacts(handle, call.target);
            bool floats = std::any_of(order[1].begin(), order[1].end(),
                [&](const ArgumentBytes &bytes) { return (bytes & facts.reads).any(); });
            if (!floats) evidence |= order[0][0] & facts.offered;
        }
        if ((had & ~givenBytes(handle, call)).any()) result.wrong.insert(site);
        for (size_t i = 0; i < old.arguments.size(); ++i)
            if (onStack(old.arguments[i]) && !givenOnStack(call, old.arguments[i])
                && !anothersArgument(handle, before, old, i))
                result.wrong.insert(site);
        for (size_t i = 0; i < old.values.size() && !call.values.empty(); ++i) {
            const VarnodeData &storage = old.arguments[i];
            for (size_t j = 0; j < call.values.size(); ++j) {
                const VarnodeData &now = call.arguments[j];
                if (now.space != storage.space || now.offset >= storage.offset + storage.size
                    || storage.offset >= now.offset + now.size)
                    continue;
                if (!sameArgument(handle, storage, old.values[i], now, call.values[j])) result.wrong.insert(site);
            }
        }
        for (const std::string &comment : leftOutBefore(handle, call.target, call.arguments))
            result.added |= !comment.empty();
        for (size_t i = 0; i < call.arguments.size(); ++i) {
            if (!addedArgument(handle, old, call.arguments[i])) continue;
            // One on the stack is there because the callee reads it (passesOnStack).
            ArgumentBytes bytes = argumentBytes(handle, call.arguments[i]);
            if (call.leftover[i] || (bytes & ~had & ~evidence).any()) result.wrong.insert(site);
            else result.added = true;
        }
    }
    result.invented = (handle->parameters & ~parameters & ~handle->addedSources).any();
    return result;
}

// Virtual calls. An MSVC virtual call loads the vfptr from an object and calls through one of its slots:
// `(**(code **)(*this + 0x10))(this)`. Where the object's class is known, from the function being a slot of
// known vftables (its `this` is then one of their objects) or from a pointer typed with a class's name, the
// pass names the slot's possible targets in a comment at the call and gives the call the targets' prototype
// when they all agree, so arguments the call-site heuristics drop (an argument passed through untouched) are
// kept. On 32-bit x86, where MSVC passes `this` in ECX (__thiscall) but an indirect call defaults to __cdecl,
// such a call whose targets agree on no prototype gets __thiscall when its ECX holds the object pointer. Calls whose
// object has no known class are left alone. Everything is per call site and is undone
// before the next top-level decompilation.
constexpr size_t virtualSiteLimit = 64;
constexpr size_t virtualCommentNames = 6;

const Varnode *stripCopies(const Varnode *vn) {
    for (int4 depth = 0; depth < 16 && vn->isWritten(); ++depth) {
        const PcodeOp *def = vn->getDef();
        if (def->code() != CPUI_COPY && def->code() != CPUI_CAST) break;
        vn = def->getIn(0);
    }
    return vn;
}

// `vn` as `base + offset` for a constant offset (INT_ADD, PTRSUB or a constant-index PTRADD).
const Varnode *splitOffset(const Varnode *vn, intb &offset) {
    offset = 0;
    vn = stripCopies(vn);
    if (!vn->isWritten()) return vn;
    const PcodeOp *def = vn->getDef();
    switch (def->code()) {
    case CPUI_INT_ADD:
    case CPUI_PTRSUB:
        if (def->getIn(1)->isConstant()) {
            const Varnode *constant = def->getIn(1);
            offset = sign_extend((intb)constant->getOffset(), constant->getSize() * 8 - 1);
            return stripCopies(def->getIn(0));
        }
        break;
    case CPUI_PTRADD:
        if (def->getIn(1)->isConstant() && def->getIn(2)->isConstant()) {
            const Varnode *index = def->getIn(1);
            offset = sign_extend((intb)index->getOffset(), index->getSize() * 8 - 1) * (intb)def->getIn(2)->getOffset();
            return stripCopies(def->getIn(0));
        }
        break;
    default:
        break;
    }
    return vn;
}

// A vfptr call's shape: the call target is `*(*(object + vfptr) + slot)`.
struct VirtualShape {
    const Varnode *object = nullptr;
    intb vfptr = 0;
    intb slot = 0;
};

bool virtualShape(const PcodeOp *call, VirtualShape &shape) {
    const Varnode *target = stripCopies(call->getIn(0));
    if (!target->isWritten() || target->getDef()->code() != CPUI_LOAD) return false;
    const Varnode *table = splitOffset(target->getDef()->getIn(1), shape.slot);
    if (!table->isWritten() || table->getDef()->code() != CPUI_LOAD) return false;
    shape.object = splitOffset(table->getDef()->getIn(1), shape.vfptr);
    return !shape.object->isConstant();
}

// The vftables that can be the vfptr at `vfptr` bytes past an object pointer, given tables at its offset 0.
std::vector<size_t> tablesAt(const Handle *handle, const std::vector<size_t> &bases, intb vfptr) {
    std::set<size_t> result;
    for (size_t index : bases) {
        const VirtualTable &table = handle->vtables[index];
        auto found = handle->vtablesBySubobject.find({table.complete, table.offset + vfptr});
        if (found != handle->vtablesBySubobject.end()) result.insert(found->second);
    }
    return std::vector<size_t>(result.begin(), result.end());
}

// Whether `name` is the register an MSVC method takes `this` in: ECX on x86 (__thiscall), RCX on x64, x0 on ARM64.
bool isThisRegister(const std::string &name) { return name == "ECX" || name == "RCX" || name == "x0"; }

// The tables `shape`'s vfptr can hold in `function`: from the object pointer's class type, else from the function
// being a slot of known tables when the object pointer is its `this`.
std::vector<size_t> virtualTables(const Handle *handle, Funcdata *function, const VirtualShape &shape) {
    Datatype *type = shape.object->getType();
    if (type != nullptr && type->getMetatype() == TYPE_PTR) {
        auto found = handle->vtablesByType.find(static_cast<TypePointer *>(type)->getPtrTo()->getName());
        if (found != handle->vtablesByType.end()) return tablesAt(handle, found->second, shape.vfptr);
    }
    if (!shape.object->isInput()) return {};
    auto member = handle->vtablesByMember.find(function->getAddress().getOffset());
    if (member == handle->vtablesByMember.end()) return {};
    // `this` is in its register (isThisRegister), recovered as a parameter or not. On x86 a method that
    // never reads ECX recovers its first stack argument as parameter 0, which is not `this`; a stack `this` is
    // taken only from a locked __stdcall prototype (a COM method the analyst declared).
    const FuncProto &proto = function->getFuncProto();
    bool self = false;
    if (shape.object->getSpace()->getType() == IPTR_PROCESSOR) {
        std::string name = handle->arch->translate->getRegisterName(shape.object->getSpace(),
            shape.object->getOffset(), shape.object->getSize());
        self = isThisRegister(name);
    } else if (proto.numParams() > 0 && proto.getParam(0)->getAddress() == shape.object->getAddr()) {
        self = proto.isInputLocked() && proto.getModelName() == "__stdcall";
    }
    return self ? tablesAt(handle, member->second, shape.vfptr) : std::vector<size_t>{};
}

struct VirtualSite {
    Address call;
    std::vector<uintb> targets;
    intb slot = 0;
    bool partial = false;
    // The object pointer's type, when the call passes the object itself as `this`.
    Datatype *self = nullptr;
};

// Whether `target` is the runtime's pure-virtual stub (`_purecall`), which an abstract class's table holds in
// the slots it leaves pure; the call never reaches it in a correct program.
bool pureVirtual(const Handle *handle, uintb target) {
    auto name = handle->virtualNames.find(target);
    if (name == handle->virtualNames.end()) return false;
    size_t start = name->second.find_first_not_of('_');
    return start != std::string::npos && name->second.compare(start, std::string::npos, "purecall") == 0;
}

std::string virtualComment(const Handle *handle, const VirtualSite &site, int4 width) {
    std::ostringstream text;
    text << "Virtual call: vftable slot " << site.slot / width << " (+0x" << std::hex << site.slot << std::dec
         << ") -> ";
    for (size_t index = 0; index < site.targets.size() && index < virtualCommentNames; ++index) {
        if (index != 0) text << ", ";
        auto name = handle->virtualNames.find(site.targets[index]);
        if (name != handle->virtualNames.end()) text << name->second;
        else text << "sub_" << std::hex << site.targets[index] << std::dec;
    }
    if (site.targets.size() > virtualCommentNames)
        text << " (" << site.targets.size() << " targets in all)";
    if (site.partial) text << "; a truncated vftable may hold others";
    return text.str();
}

// The prototype the targets agree on, derived from their own decompilations, or null.
FuncProto *agreedPrototype(Handle *handle, Funcdata *function, const VirtualSite &site, size_t &budget) {
    const std::vector<uintb> &targets = site.targets;
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    AddrSpace *code = arch->getDefaultCodeSpace();
    std::unique_ptr<PrototypePieces> agreed;
    for (uintb target : targets) {
        if (target == function->getAddress().getOffset()) return nullptr;
        Funcdata *callee = global->queryFunction(Address(code, target));
        if (callee == nullptr) return nullptr;
        std::set<uintb> deriving{function->getAddress().getOffset()};
        if (deriveCalleePrototype(handle, callee, deriving, budget) != Derivation::Locked) return nullptr;
        auto pieces = std::make_unique<PrototypePieces>();
        callee->getFuncProto().getPieces(*pieces);
        pieces->firstVarArgSlot = -1;
        if (agreed == nullptr) {
            agreed = std::move(pieces);
            continue;
        }
        if (agreed->model != pieces->model || agreed->intypes.size() != pieces->intypes.size()) return nullptr;
        for (size_t index = 0; index < pieces->intypes.size(); ++index)
            if (agreed->intypes[index]->getSize() != pieces->intypes[index]->getSize()) return nullptr;
    }
    if (agreed == nullptr) return nullptr;
    // A target that never reads `this` derives no parameter for it, but the call still passes it. On x64 and ARM64
    // that is the first parameter. On x86 it is ECX under __thiscall, but a COM __stdcall method takes it on the
    // stack; leave those to the call site's own __thiscall check (resolveVirtualCalls).
    int4 width = arch->getDefaultDataSpace()->getAddrSize();
    bool passesThis = false;
    if (!agreed->intypes.empty()) {
        Funcdata *first = global->queryFunction(Address(code, targets.front()));
        const Address &storage = first->getFuncProto().getParam(0)->getAddress();
        std::string name = arch->translate->getRegisterName(storage.getSpace(), storage.getOffset(), width);
        passesThis = isThisRegister(name);
    }
    if (!passesThis && width == 4) return nullptr;
    if (agreed->intypes.empty()) {
        agreed->intypes.push_back(arch->types->getTypePointer(width, arch->types->getTypeVoid(),
            arch->getDefaultDataSpace()->getWordSize()));
        agreed->innames.push_back("this");
    }
    if (site.self != nullptr && site.self->getSize() == agreed->intypes[0]->getSize()) agreed->intypes[0] = site.self;
    auto proto = std::make_unique<FuncProto>();
    proto->setInternal(agreed->model != nullptr ? agreed->model : arch->defaultfp, arch->types->getTypeVoid());
    proto->setPieces(*agreed);
    proto->setOutputLock(false);
    return proto.release();
}

// An unlocked prototype on `model`: the call site still recovers its own arguments, from the model's storage.
FuncProto *unlockedPrototype(Architecture *arch, ProtoModel *model) {
    auto proto = std::make_unique<FuncProto>();
    proto->setInternal(model, arch->types->getTypeVoid());
    return proto.release();
}

// Whether the __thiscall given to the call at `address` passes something other than the vfptr's object in ECX.
bool foreignThis(Handle *handle, Funcdata *function, const Address &address) {
    for (int4 i = 0; i < function->numCalls(); ++i) {
        FuncCallSpecs *call = function->getCallSpecs(i);
        const PcodeOp *op = call->getOp();
        if (op == nullptr || op->getAddr() != address) continue;
        VirtualShape shape;
        if (op->code() != CPUI_CALLIND || !virtualShape(op, shape)) return true;
        for (int4 param = 0; param < call->numParams() && param + 1 < op->numInput(); ++param) {
            ProtoParameter *input = call->getParam(param);
            std::string name = handle->arch->translate->getRegisterName(input->getAddress().getSpace(),
                input->getAddress().getOffset(), input->getSize());
            if (name == "ECX") return stripCopies(op->getIn(param + 1)) != shape.object;
        }
        return false;
    }
    return false;
}

void clearVirtualCalls(Handle *handle) {
    Architecture *arch = handle->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    for (uintb entry : handle->virtualTouched) {
        Address address(arch->getDefaultCodeSpace(), entry);
        Funcdata *function = global->queryFunction(address);
        if (function != nullptr) {
            // Override::clear is private; ending the member's lifetime (its destructor clears and frees every
            // override) and starting a fresh one is the public equivalent.
            Override &overrides = function->getOverride();
            overrides.~Override();
            new (&overrides) Override();
        }
        arch->commentdb->clearType(address, Comment::user2);
    }
    handle->virtualTouched.clear();
}

// Runs after `function`'s first analysis; re-analyzes it when it changes a call site.
void resolveVirtualCalls(Handle *handle, Funcdata *function, const Address &low, const Address &high,
                         rampage::TypeHintContext &hintContext) {
    Architecture *arch = handle->arch;
    int4 width = arch->getDefaultDataSpace()->getAddrSize();
    ProtoModel *thiscall = width == 4 ? arch->getModel("__thiscall") : nullptr;
    std::vector<VirtualSite> sites;
    std::vector<Address> fallbacks;
    for (int4 i = 0; i < function->numCalls() && sites.size() + fallbacks.size() < virtualSiteLimit; ++i) {
        const PcodeOp *op = function->getCallSpecs(i)->getOp();
        VirtualShape shape;
        if (op == nullptr || op->code() != CPUI_CALLIND || !virtualShape(op, shape)) continue;
        VirtualSite site{op->getAddr(), {}, shape.slot, false, nullptr};
        Datatype *type = shape.object->getType();
        if (shape.vfptr == 0 && type != nullptr && type->getMetatype() == TYPE_PTR) site.self = type;
        if (shape.slot >= 0 && shape.slot % width == 0) {
            size_t slot = shape.slot / width;
            std::set<uintb> targets;
            for (size_t index : virtualTables(handle, function, shape)) {
                const VirtualTable &table = handle->vtables[index];
                if (slot < table.slots.size()) {
                    if (!pureVirtual(handle, table.slots[slot])) targets.insert(table.slots[slot]);
                } else if (table.truncated) {
                    site.partial = true;
                }
            }
            site.targets.assign(targets.begin(), targets.end());
        }
        // A call whose object has no known class keeps Ghidra's default: a double load is also a C operations
        // table (`ctx->ops->fn(ctx)`) or a callback behind a pointer field.
        if (!site.targets.empty()) sites.push_back(std::move(site));
    }
    if (sites.empty() && fallbacks.empty()) return;
    Address entry = function->getAddress();
    handle->virtualTouched.insert(entry.getOffset());
    arch->clearAnalysis(function);
    size_t budget = calleePrototypeBudget;
    for (const VirtualSite &site : sites) {
        arch->commentdb->addCommentNoDuplicate(Comment::user2, entry, site.call, virtualComment(handle, site, width));
        FuncProto *proto = site.partial ? nullptr : agreedPrototype(handle, function, site, budget);
        if (proto != nullptr) function->getOverride().insertProtoOverride(site.call, proto);
        else if (thiscall != nullptr) fallbacks.push_back(site.call);
    }
    for (const Address &call : fallbacks)
        function->getOverride().insertProtoOverride(call, unlockedPrototype(arch, thiscall));
    for (int4 pass = 0; pass < 2; ++pass) {
        hintContext.edges = 0;
        rampage::followFlow(*function, low, high);
        arch->allacts.getCurrent()->reset(*function);
        arch->allacts.getCurrent()->perform(*function);
        std::vector<Address> foreign;
        for (const Address &call : fallbacks)
            if (foreignThis(handle, function, call)) foreign.push_back(call);
        if (foreign.empty() || pass == 1) break;
        // ECX held something else: this is not a __thiscall vfptr call (a COM __stdcall method, say).
        for (const Address &call : foreign)
            function->getOverride().insertProtoOverride(call, unlockedPrototype(arch, arch->defaultfp));
        arch->clearAnalysis(function);
    }
}

} // namespace

extern "C" {

size_t rampage_sleigh_result_size() noexcept { return sizeof(DecodeResult); }

size_t rampage_sleigh_metadata_size() noexcept { return sizeof(DecodeMetadata); }

void rampage_sleigh_metadata(void *pointer, DecodeMetadata *result) noexcept {
    if (result == nullptr) return;
    memset(result, 0, sizeof(*result));
    result->status = 1;
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh) {
        decodeError(result->error, "Uninitialized instruction decoder");
        return;
    }
    try {
        int4 alignment = handle->sleigh->getAlignment();
        if (alignment <= 0) throw LowlevelError("Invalid instruction alignment");
        decodeSpaces(*handle->sleigh, *result);
        AddrSpace *code = handle->sleigh->getDefaultCodeSpace();
        if (code == nullptr) throw LowlevelError("Missing default code space");
        result->bigEndian = handle->sleigh->isBigEndian() ? 1 : 0;
        result->codeBigEndian = code->isBigEndian() ? 1 : 0;
        result->alignment = uint32_t(alignment);
        decodeText(result->processorHelper, handle->processorHelper);
        result->status = 0;
    } catch (const DecodeLimit &) {
        decodeError(result->error, "Decoder metadata budget exceeded");
    } catch (const LowlevelError &error) {
        decodeError(result->error, error.explain.c_str());
    } catch (const std::exception &error) {
        decodeError(result->error, error.what());
    } catch (...) {
        decodeError(result->error, "Unexpected native decoder metadata exception");
    }
}


// Paths here are private Rust ABI inputs selected only from the verified embedded registry.
void *rampage_sleigh_open(const char *home, const char *sla, const char *pspec) noexcept {
    std::unique_ptr<DecodeHandle> handle;
    try {
        handle.reset(new DecodeHandle());
        ensureDecompilerStarted(home);
        handle->sleigh.reset(new DecodeSleigh(&handle->image, &handle->context));
        std::ostringstream xml;
        xml << "<sleigh>";
        xml_escape(xml, sla);
        xml << "</sleigh>";
        std::istringstream source(xml.str());
        DocumentStorage store;
        store.registerTag(store.parseDocument(source)->getRoot());
        handle->sleigh->initialize(store);
        handle->movesFloats = strstr(sla, "/riscv.") != nullptr;
        Document *processor = store.openDocument(pspec);
        for (const Element *child : processor->getRoot()->getChildren()) {
            if (child->getName() == "properties") {
                for (const Element *property : child->getChildren()) {
                    if (property->getName() == "property"
                        && property->getAttributeValue("key") == "parallelInstructionHelperClass")
                        handle->processorHelper = property->getAttributeValue("value");
                }
            }
            if (child->getName() == "context_data") {
                XmlDecode decoder(handle->sleigh.get(), child);
                handle->context.decodeFromSpec(decoder);
            }
        }
        handle->image.code = handle->sleigh->getDefaultCodeSpace();
        handle->sleigh->allowContextSet(false);
    } catch (const LowlevelError &error) {
        if (handle) decodeError(handle->error, error.explain.c_str());
    } catch (const DecoderError &error) {
        if (handle) decodeError(handle->error, error.explain.c_str());
    } catch (const std::exception &error) {
        if (handle) decodeError(handle->error, error.what());
    } catch (...) {
        if (handle) decodeError(handle->error, "Unexpected native decoder initialization exception");
    }
    return handle.release();
}

const char *rampage_sleigh_error(void *pointer) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    return handle->error[0] == 0 ? nullptr : handle->error;
}

// Status: valid, invalid, truncated, unavailable, unimplemented, limit, internal, ambiguous tail.
static void decodeInto(void *pointer, uint64_t base, const uint8_t *bytes, size_t size, DecodeResult *result,
                       DecodeOp *extra, size_t extraCapacity) noexcept {
    if (result == nullptr) return;
    if (extra == nullptr) extraCapacity = 0;
    // The ops, most of the record, are cleared one at a time as they are filled.
    memset(result, 0, offsetof(DecodeResult, ops));
    result->status = 6;
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh) {
        decodeError(result->error, "Uninitialized instruction decoder");
        return;
    }
    try {
        handle->sleigh->clearCache();
        handle->sleigh->allowContextSet(handle->contextCommits);
        handle->image.bytes.clear();
        handle->image.padded = false;
        if (size > decodeMaxWindow) throw DecodeLimit();
        decodeSpaces(*handle->sleigh, *result);
        result->processorHelperRequired = !handle->processorHelper.empty();
        if (size == 0 || bytes == nullptr || base > handle->image.code->getHighest()
            || size - 1 > handle->image.code->getHighest() - base) {
            result->status = 3;
            return;
        }
        handle->image.base = base;
        handle->image.bytes.assign(bytes, bytes + size);
        Address address(handle->image.code, base);
        if (base % handle->sleigh->getAlignment() != 0) {
            result->status = 1;
            decodeError(result->error, "Instruction address is not aligned");
            return;
        }
        int4 length = handle->sleigh->instructionLength(address);
        handle->image.require(length, address);
        result->length = uint32_t(length);
        result->contextMediatedFlow = handle->sleigh->hasContextCommits(address);
        DecodeAssembly assembly(*result);
        if (handle->sleigh->printAssembly(assembly, address) != length)
            throw LowlevelError("Inconsistent assembly instruction length");
        DecodePcode pcode(*result, *handle->sleigh, extra, extraCapacity);
        MoveEmit moves(*handle->sleigh, pcode);
        int4 extent = handle->sleigh->oneInstruction(handle->movesFloats ? static_cast<PcodeEmit &>(moves) : pcode,
                                                     address);
        result->contextMediatedFlow |= handle->sleigh->hasContextCommits(address);
        handle->image.require(extent, address);
        result->extent = uint32_t(extent);
        result->status = 0;
    } catch (const DecodeLimit &) {
        result->status = 5;
        decodeError(result->error, "Instruction decoder output or window budget exceeded");
    } catch (const UnimplError &error) {
        result->status = 4;
        if (error.instruction_length > 0) {
            if (size_t(error.instruction_length) <= handle->image.bytes.size())
                result->extent = uint32_t(error.instruction_length);
            else result->status = 2;
        }
        decodeError(result->error, error.explain.c_str());
    } catch (const DataUnavailError &error) {
        result->status = 2;
        decodeError(result->error, error.explain.c_str());
    } catch (const BadDataError &error) {
        result->status = handle->image.padded ? 7 : 1;
        decodeError(result->error, error.explain.c_str());
    } catch (const LowlevelError &error) {
        result->status = 6;
        decodeError(result->error, error.explain.c_str());
    } catch (const DecoderError &error) {
        result->status = 6;
        decodeError(result->error, error.explain.c_str());
    } catch (const std::exception &error) {
        result->status = 6;
        decodeError(result->error, error.what());
    } catch (...) {
        result->status = 6;
        decodeError(result->error, "Unexpected native instruction decoder exception");
    }
}

void rampage_sleigh_decode(void *pointer, uint64_t base, const uint8_t *bytes,
                          size_t size, DecodeResult *result) noexcept {
    decodeInto(pointer, base, bytes, size, result, nullptr, 0);
}

// As rampage_sleigh_decode, with ops past the result's own array written to `extra` (at most `capacity`), for
// instructions with long p-code such as AVX per-element operations. `opCount` counts both.
void rampage_sleigh_decode_extended(void *pointer, uint64_t base, const uint8_t *bytes, size_t size,
                                    DecodeResult *result, DecodeOp *extra, size_t capacity) noexcept {
    decodeInto(pointer, base, bytes, size, result, extra, capacity);
}

size_t rampage_sleigh_op_size() noexcept { return sizeof(DecodeOp); }

void rampage_sleigh_close(void *pointer) noexcept {
    try { delete static_cast<DecodeHandle *>(pointer); } catch (...) {}
}

// A named register's storage: translator space index, byte offset and size. Returns 0 for an unknown name.
uint8_t rampage_sleigh_register(void *pointer, const char *name, uint32_t *space, uint64_t *offset,
                                uint32_t *size) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh || name == nullptr || space == nullptr
        || offset == nullptr || size == nullptr)
        return 0;
    try {
        const VarnodeData &value = handle->sleigh->getRegister(name);
        for (int4 i = 0; i < handle->sleigh->numSpaces(); ++i) {
            if (handle->sleigh->getSpace(i) == value.space) {
                *space = uint32_t(i);
                *offset = value.offset;
                *size = value.size;
                return 1;
            }
        }
    } catch (...) {}
    return 0;
}

// The name of the register at `offset` of translator space `space` holding `size` bytes there (Ghidra's
// getRegisterName: the register itself, or the smallest one containing the range), truncated to `capacity`, with the
// register's own offset in `base`. Returns 0 when no register covers the range.
uint8_t rampage_sleigh_register_name(void *pointer, uint32_t space, uint64_t offset, uint32_t size, char *output,
                                     size_t capacity, uint64_t *base) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh || output == nullptr || capacity == 0
        || base == nullptr || space >= uint32_t(handle->sleigh->numSpaces()))
        return 0;
    try {
        AddrSpace *addressSpace = handle->sleigh->getSpace(int4(space));
        if (addressSpace == nullptr) return 0;
        std::string name = handle->sleigh->getRegisterName(addressSpace, offset, int4(size));
        if (name.empty()) return 0;
        const VarnodeData &value = handle->sleigh->getRegister(name);
        *base = value.offset;
        size_t length = std::min(name.size(), capacity - 1);
        memcpy(output, name.data(), length);
        output[length] = 0;
        return 1;
    } catch (...) {}
    return 0;
}

// The name of user-defined p-code operation `index` (a CALLOTHER's first input), truncated to `capacity`.
uint8_t rampage_sleigh_userop_name(void *pointer, uint32_t index, char *output, size_t capacity) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh || output == nullptr || capacity == 0)
        return 0;
    try {
        std::vector<std::string> names;
        handle->sleigh->getUserOpNames(names);
        if (index >= names.size()) return 0;
        size_t length = std::min(names[index].size(), capacity - 1);
        memcpy(output, names[index].data(), length);
        output[length] = 0;
        return 1;
    } catch (...) {}
    return 0;
}

// Lets later decodes store their context commits (globalset), as an interpreter following one path needs.
void rampage_sleigh_keep_context_commits(void *pointer, uint8_t keep) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle != nullptr) handle->contextCommits = keep != 0;
}

// Sets a context variable's default (such as ARM TMode) for later decodes. Returns 0 for an unknown variable.
uint8_t rampage_sleigh_set_context(void *pointer, const char *name, uint32_t value) noexcept {
    DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
    if (handle == nullptr || handle->error[0] != 0 || !handle->sleigh || name == nullptr) return 0;
    try {
        handle->context.setVariableDefault(name, value);
        // Paint every code address too: a processor specification's context_set overrides the default.
        handle->context.setVariableRegion(name, Address(handle->image.code, 0), Address(), value);
        handle->sleigh->clearCache();
        return 1;
    } catch (...) {}
    return 0;
}

// Private test probe against actual translator space identities, including Harvard code/mem/codebyte.
uint8_t rampage_sleigh_test_loader_isolation(void *pointer) noexcept {
    try {
        DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
        if (handle == nullptr || !handle->sleigh || handle->error[0] != 0) return 0;
        DecodeImage image;
        image.code = handle->sleigh->getDefaultCodeSpace();
        image.bytes.push_back(0xa5);
        uint1 output[16]{};
        image.loadInstruction(output, 16, Address(image.code, 0));
        if (output[0] != 0xa5 || !image.padded) return 0;
        image.validateInstruction(1, Address(image.code, 0));
        try {
            image.validateInstruction(2, Address(image.code, 0));
            return 0;
        } catch (const DataUnavailError &) {}
        for (int4 i = 0; i < handle->sleigh->numSpaces(); ++i) {
            AddrSpace *space = handle->sleigh->getSpace(i);
            if (space == nullptr) continue;
            try {
                image.loadFill(output, 1, Address(space, 0));
                return 0;
            } catch (const DataUnavailError &) {}
            if (space == image.code) continue;
            try {
                image.loadInstruction(output, 1, Address(space, 0));
                return 0;
            } catch (const DataUnavailError &) {}
            try {
                image.validateInstruction(1, Address(space, 0));
                return 0;
            } catch (const DataUnavailError &) {}
        }
        return 1;
    } catch (...) { return 0; }
}

uint8_t rampage_memimage_test_space_isolation(void *pointer) noexcept {
    try {
        DecodeHandle *handle = static_cast<DecodeHandle *>(pointer);
        if (handle == nullptr || !handle->sleigh || handle->error[0] != 0) return 0;
        AddrSpace *code = handle->sleigh->getDefaultCodeSpace();
        Segment segment{0, {0xa5}, 2, true, true, false};
        Segment writable{0x10, {0xb6}, 1, true, false, true};
        Segment unreadable{0x20, {0xc7}, 1, false, false, false};
        Segment readonlyData{0x30, {0xd8}, 2, true, false, false};
        MemImage image({segment, writable, unreadable, readonlyData});
        RangeList unattached;
        image.getReadonly(unattached);
        if (!unattached.empty()) return 0;
        image.attachToSpace(code);
        RangeList readonly;
        image.getReadonly(readonly);
        if (readonly.numRanges() != 2) return 0;
        for (const Range &range : readonly) {
            if (range.getSpace() != code) return 0;
        }
        if (!readonly.inRange(Address(code, 0), 2)
            || !readonly.inRange(Address(code, 0x30), 2)
            || readonly.inRange(Address(code, 0x10), 1)
            || readonly.inRange(Address(code, 0x20), 1)) return 0;
        if (!image.dataRange(Address(code, 0x30), 2)
            || image.dataRange(Address(code, 0), 1)) return 0;
        uint1 output[2]{};
        image.loadFill(output, 2, Address(code, 0));
        if (output[0] != 0xa5 || output[1] != 0) return 0;
        image.loadInstruction(output, 1, Address(code, 0));
        image.validateInstruction(1, Address(code, 0));
        if (image.loadString(output, 1, Address(code, 0)) != 1 || output[0] != 0xa5) return 0;
        int4 rejected = 0;
        for (int4 i = 0; i < handle->sleigh->numSpaces(); ++i) {
            AddrSpace *space = handle->sleigh->getSpace(i);
            if (space == nullptr || space == code) continue;
            ++rejected;
            if (readonly.inRange(Address(space, 0), 1)
                || readonly.inRange(Address(space, 0x30), 1)
                || image.dataRange(Address(space, 0x30), 2)) return 0;
            try { image.loadFill(output, 1, Address(space, 0)); return 0; }
            catch (const DataUnavailError &) {}
            try { image.loadInstruction(output, 1, Address(space, 0)); return 0; }
            catch (const DataUnavailError &) {}
            try { image.validateInstruction(1, Address(space, 0)); return 0; }
            catch (const DataUnavailError &) {}
            try { image.loadString(output, 1, Address(space, 0)); return 0; }
            catch (const DataUnavailError &) {}
        }
        return rejected > 0 ? 1 : 0;
    } catch (...) { return 0; }
}

uint8_t rampage_sleigh_test_parser_read(int32_t start, int32_t size, uint32_t offset,
                                      uint8_t bits, uint32_t *output) noexcept {
    if (output == nullptr) return 2;
    *output = 0;
    try {
        ParserContext parser(nullptr, nullptr);
        for (uint4 i = 0; i < 16; ++i) parser.getBuffer()[i] = uint1(i + 1);
        *output = bits != 0 ? parser.getInstructionBits(start, size, offset)
                            : parser.getInstructionBytes(start, size, offset);
        return 0;
    } catch (const BadDataError &) { return 1; }
    catch (...) { return 2; }
}

// Opens a decompiler over the given segments. `langid` is Ghidra's 5-part id, e.g. "x86:LE:64:default:gcc".
// Returns an error handle on failure, or null if the handle itself could not be allocated.
void *rampage_decomp_open(const char *sleighhome, const char *langid, size_t nseg, const uint64_t *bases,
                          const uint8_t *const *ptrs, const size_t *lens, const uint64_t *sizes,
                          const uint8_t *readable, const uint8_t *executable, const uint8_t *writable) noexcept {
    std::unique_ptr<Handle> handle;
    std::unique_ptr<MemArchitecture, DeleteArchitecture> arch;
    bool initializing = false;
    try {
        handle.reset(new Handle());
        ensureDecompilerStarted(sleighhome);
        std::vector<Segment> segments;
        for (size_t i = 0; i < nseg; ++i) {
            Segment seg;
            seg.base = bases[i];
            if (lens[i] != 0) seg.bytes.assign(ptrs[i], ptrs[i] + lens[i]);
            seg.size = sizes[i];
            seg.readable = readable[i] != 0;
            seg.executable = executable[i] != 0;
            seg.writable = writable[i] != 0;
            segments.push_back(std::move(seg));
        }
        std::unique_ptr<MemImage> image(new MemImage(std::move(segments)));
        arch.reset(new MemArchitecture(langid, image.get(), &std::cerr));
        image.release();
        DocumentStorage store;
        initializing = true;
        arch->init(store);
        initializing = false;
        // 32-bit ARM: a recovered prototype lists r0-r3 before s0-s15 (Ghidra's sections put the VFP registers
        // first), so a hard-float method's `this` stays its first parameter. Soft-float code passes nothing in VFP
        // registers, so its prototypes are unchanged.
        if (std::strncmp(langid, "ARM:", 4) == 0) {
            arch->coreRegistersFirst = true;
            // The ARM specs name no return address, so a jump to the saved one (`ldrls pc, [sp], #4`, how a lone
            // `push {lr}` is popped) reads as an indirect jump instead of a return. Set after init: named in the
            // spec, it would also join every prototype model's effects.
            arch->defaultReturnAddr = arch->translate->getRegister("lr");
            arch->plainReturnJumps = true;
        }
        std::unique_ptr<rampage::TokenEmitter> emitter(new rampage::TokenEmitter(handle->tokens));
        arch->printer().setEmitter(emitter.get());
        handle->emitter = emitter.release();
        // Not at the very end: constants like -1 would read as the function there.
        const uintb highest = arch->getDefaultCodeSpace()->getHighest();
        handle->nextExternal = highest < 0xffffffff ? highest : highest - (highest >> 8) - 0x123456;
        Handle *owner = handle.get();
        arch->commentArguments = [owner](const ghidra::FuncCallSpecs &call, std::vector<std::string> &before,
                                         std::vector<std::string> &after) {
            commentArguments(owner, call, before, after);
        };
        arch->passesOnStack = [owner](const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) {
            return passesOnStack(owner, call, trial);
        };
        arch->calleeReadsStack = [owner](const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) {
            return calleeReadsStack(owner, call, trial);
        };
        arch->derivedPrototype = [owner](uintb entry) { return owner->derivedPieces.count(entry) != 0; };
        registerJoins(arch.get());
        handle->arch = arch.release();
    } catch (const LowlevelError &error) {
        if (handle) setError(handle.get(), error.explain.c_str(), true);
    } catch (const DecoderError &error) {
        if (handle) setError(handle.get(), error.explain.c_str(), true);
    } catch (const std::exception &error) {
        if (handle) {
            handle->unsafeCleanup = initializing;
            handle->arch = arch.release();
            setError(handle.get(), error.what(), true);
        }
    } catch (...) {
        if (handle) {
            handle->unsafeCleanup = initializing;
            handle->arch = arch.release();
            setError(handle.get(), "Unexpected native decompiler exception", true);
        }
    }
    return handle.release();
}

// Registers a known function address with a name, so calls to it render by name rather than by address. Must be
// called before decompiling callers. Ignored on failure (e.g. an address outside any space).
void rampage_decomp_add_symbol(void *h, uint64_t addr, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch == nullptr || handle->poisoned || name == nullptr || name[0] == '\0') return;
    mutate(handle, [&](bool &nativeMutation) {
        Architecture *arch = handle->arch;
        Address entry(arch->getDefaultCodeSpace(), addr);
        Scope *global = arch->symboltab->getGlobalScope();
        if (global->queryFunction(entry) == nullptr) {
            nativeMutation = true;
            global->addFunction(entry, name);
        }
    });
}

const char *rampage_decomp_symbol(void *h, uint64_t addr, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        Address entry(handle->arch->getDefaultCodeSpace(), addr);
        Scope *global = handle->arch->symboltab->getGlobalScope();
        Funcdata *function = global->queryFunction(entry);
        nativeMutation = true;
        if (function == nullptr) global->addFunction(entry, name);
        else {
            global->renameSymbol(function->getSymbol(), name);
            rampage::setDisplayName(*function, name);
        }
    });
}

// An address of no mapped byte and no function, for one that has none in the image.
static uintb externalAddress(Handle *handle) {
    AddrSpace *space = handle->arch->getDefaultCodeSpace();
    Scope *global = handle->arch->symboltab->getGlobalScope();
    const uintb size = handle->arch->min_funcsymbol_size;
    if (handle->nextExternal < size) throw LowlevelError("No address available for external function");
    uintb candidate = (handle->nextExternal - (size - 1)) / size * size;
    bool free = false;
    uintb attempts = 0;
    while (candidate >= size && !free && attempts++ < 65536) {
        free = global->findOverlap(Address(space, candidate), size) == nullptr;
        for (uintb offset = 0; offset < size; ++offset) {
            if (handle->arch->mapped(candidate + offset)
                || global->queryFunction(Address(space, candidate + offset)) != nullptr) free = false;
        }
        if (!free) candidate -= size;
    }
    if (!free) throw LowlevelError("No address available for external function");
    handle->nextExternal = candidate - 1;
    return candidate;
}

const char *rampage_decomp_import(void *h, uint64_t slot, uint64_t target, uint8_t hasTarget,
                                const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        AddrSpace *space = handle->arch->getDefaultCodeSpace();
        Scope *global = handle->arch->symboltab->getGlobalScope();
        if (handle->imports.find(slot) != handle->imports.end())
            throw LowlevelError("Import slot is already registered");
        if (hasTarget == 0) {
            target = externalAddress(handle);
            nativeMutation = true;
            global->addFunction(Address(space, target), name);
            handle->externalSlots[target] = slot;
        }
        if (global->queryFunction(Address(space, target)) == nullptr)
            throw LowlevelError("Import target is not registered");
        nativeMutation = true;
        handle->imports[slot] = global->addExternalRef(Address(space, slot), Address(space, target), name);
    });
}

const char *rampage_decomp_prototype(void *h, uint64_t addr, uint8_t indirect, uint8_t runtime,
                                     const char *text) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        Address entry(handle->arch->getDefaultCodeSpace(), addr);
        Scope *global = handle->arch->symboltab->getGlobalScope();
        nativeMutation = indirect != 0;
        Funcdata *function = indirect != 0 ? global->queryExternalRefFunction(entry) : global->queryFunction(entry);
        if (function == nullptr) throw LowlevelError("Prototype target is not registered");
        nativeMutation = true;
        PrototypePieces pieces = rampage::declaredPrototype(handle->arch, text);
        handle->arch->clearAnalysis(function);
        function->getFuncProto().setPieces(pieces);
        std::set<Address> &runtimes = handle->arch->runtimePrototypes;
        if (runtime != 0) runtimes.insert(function->getAddress());
        else runtimes.erase(function->getAddress());
    });
}

// Says how the image's system calls take their number and arguments, return their result, say that they failed (a
// register's name, or an empty text) and what they destroy: names of registers, separated by spaces. Arguments that do
// not fit lie at `stack` from the stack pointer, unless that is 0. Once for a decompiler.
const char *rampage_decomp_system_call_registers(void *h, const char *number, const char *arguments, const char *result,
                                                 const char *error, const char *clobbered, uint32_t stack) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (handle->systemCallRegisters != nullptr) throw LowlevelError("System calls are already described");
        const auto words = [](const char *text) {
            std::istringstream source(text);
            return std::vector<std::string>(std::istream_iterator<std::string>(source), {});
        };
        const rampage::SystemCallRegisters registers{number, words(arguments), result, words(clobbered), error,
                                                     int(stack)};
        VarnodeData flag{nullptr, 0, 0};
        if (!registers.error.empty()) flag = handle->arch->translate->getRegister(registers.error);
        nativeMutation = true;
        handle->arch->jumpSleigh().systemCallError = flag;
        handle->systemCallRegisters = std::make_unique<rampage::SystemCallRegisters>(registers);
    });
}

// Makes the `count` instructions at `sites` calls of one function, declared by `text`, with at most `most` arguments
// unless that is 0; if `numbered`, its first parameter is the system call's number.
const char *rampage_decomp_system_call(void *h, const char *text, uint32_t most, uint8_t numbered, uint8_t noReturn,
                                       const uint64_t *sites, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (handle->systemCallRegisters == nullptr) throw LowlevelError("System calls are not described");
        PrototypePieces pieces = rampage::declaredPrototype(handle->arch, text);
        nativeMutation = true;
        ProtoModel *&model = handle->systemCallModels[{most, numbered != 0}];
        if (model == nullptr)
            model = rampage::systemCallModel(*handle->arch, *handle->systemCallRegisters, most, numbered != 0);
        pieces.model = model;
        const uintb entry = externalAddress(handle);
        FunctionSymbol *symbol = handle->arch->symboltab->getGlobalScope()->addFunction(
            Address(handle->arch->getDefaultCodeSpace(), entry), pieces.name);
        FuncProto &prototype = symbol->getFunction()->getFuncProto();
        prototype.setPieces(pieces);
        prototype.setNoReturn(noReturn != 0);
        handle->systemCallEntries.insert(entry);
        for (size_t i = 0; i < count; ++i) handle->arch->jumpSleigh().systemCalls[sites[i]] = entry;
    });
}

// Marks a function, or the external function an import slot names, as never returning: the decompiler then ends
// control flow at calls to it.
const char *rampage_decomp_noreturn(void *h, uint64_t addr, uint8_t indirect) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        Address entry(handle->arch->getDefaultCodeSpace(), addr);
        Scope *global = handle->arch->symboltab->getGlobalScope();
        Funcdata *function = indirect != 0 ? global->queryExternalRefFunction(entry) : global->queryFunction(entry);
        if (function == nullptr) throw LowlevelError("Noreturn target is not registered");
        nativeMutation = true;
        handle->arch->clearAnalysis(function);
        function->getFuncProto().setNoReturn(true);
    });
}

// Marks the direct jump at `site` as a call to its target followed by a return (a tail call), for targets with no
// code in the image to flow into.
const char *rampage_decomp_tail_call(void *h, uint64_t site) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (site > handle->arch->getDefaultCodeSpace()->getHighest())
            throw LowlevelError("Tail call site exceeds the code space");
        if (handle->tailCalls.size() >= 65536) throw LowlevelError("Tail call sites exceed 65536");
        nativeMutation = true;
        handle->tailCalls.insert(site);
    });
}

// Says which functions, `count` entries in ascending order, a direct jump from another function calls: such a jump,
// conditional or not, reads as a call followed by a return rather than as flow into the function's code. Replaces the
// entries given before.
static void checkEntries(Handle *handle, const uint64_t *entries, size_t count) {
    if (count != 0 && entries == nullptr) throw LowlevelError("Missing function list");
    uintb highest = handle->arch->getDefaultCodeSpace()->getHighest();
    for (size_t index = 0; index < count; ++index)
        if (entries[index] > highest || (index != 0 && entries[index] <= entries[index - 1]))
            throw LowlevelError("Functions exceed the code space or are not in ascending order");
}

const char *rampage_decomp_called_functions(void *h, const uint64_t *entries, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        checkEntries(handle, entries, count);
        nativeMutation = true;
        handle->arch->calledFunctions.assign(entries, entries + count);
    });
}

const char *rampage_decomp_separate_functions(void *h, const uint64_t *entries, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        checkEntries(handle, entries, count);
        nativeMutation = true;
        handle->arch->separateFunctions.assign(entries, entries + count);
    });
}

// Says which call instructions, `count` addresses in ascending order, only jump. Replaces those given before.
const char *rampage_decomp_far_jumps(void *h, const uint64_t *sites, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        checkEntries(handle, sites, count);
        nativeMutation = true;
        handle->arch->jumpSleigh().farJumps.assign(sites, sites + count);
    });
}

// Says which calls through a register never return, `count` addresses in ascending order. Replaces those given before.
const char *rampage_decomp_final_calls(void *h, const uint64_t *sites, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        checkEntries(handle, sites, count);
        nativeMutation = true;
        handle->arch->jumpSleigh().finalCalls.assign(sites, sites + count);
    });
}

// Says which calls through a register only jump to what a slot holds: `count` pairs of the call and the slot, in
// ascending order of the first. Replaces those given before.
const char *rampage_decomp_slot_jumps(void *h, const uint64_t *sites, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        const uintb highest = handle->arch->getDefaultCodeSpace()->getHighest();
        std::map<uintb, uintb> slots;
        for (size_t i = 0; i < count; ++i) {
            const uintb site = sites[2 * i], slot = sites[2 * i + 1];
            if (site > highest || slot > highest) throw LowlevelError("Slot jump exceeds the code space");
            if (!slots.empty() && slots.rbegin()->first >= site) throw LowlevelError("Slot jumps are not in order");
            slots.emplace_hint(slots.end(), site, slot);
        }
        nativeMutation = true;
        handle->arch->jumpSleigh().slotJumps = std::move(slots);
    });
}

// Says where calls and jumps go: the function each of `stubCount` stubs leads to, for those to the stub, and the one
// each of `siteCount` calls or jumps through a register goes to. Both are pairs of addresses, in ascending order of the
// first. They then read as direct ones to that function. Replaces those given before.
const char *rampage_decomp_call_targets(void *h, const uint64_t *stubs, size_t stubCount, const uint64_t *sites,
                                        size_t siteCount) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        const uintb highest = handle->arch->getDefaultCodeSpace()->getHighest();
        const auto read = [&](const uint64_t *pairs, size_t count) {
            std::map<uintb, uintb> targets;
            for (size_t i = 0; i < count; ++i) {
                const uintb from = pairs[2 * i], to = pairs[2 * i + 1];
                if (from > highest || to > highest) throw LowlevelError("Call target exceeds the code space");
                if (!targets.empty() && targets.rbegin()->first >= from)
                    throw LowlevelError("Call targets are not in order");
                targets.emplace_hint(targets.end(), from, to);
            }
            return targets;
        };
        std::map<uintb, uintb> stubTargets = read(stubs, stubCount), knownTargets = read(sites, siteCount);
        nativeMutation = true;
        handle->arch->jumpSleigh().stubTargets = std::move(stubTargets);
        handle->arch->jumpSleigh().knownTargets = std::move(knownTargets);
    });
}

// Says where each `__builtin_setjmp` resumes: `count` triples of the instruction that puts the stack pointer aside, the
// call or branch behind it, to which no path leads but by the first, and the code a `__builtin_longjmp` enters. Between
// the first two a branch there if `__builtin_setjmp()` is not 0 is added. Replaces those given before.
const char *rampage_decomp_resumes(void *h, const uint64_t *sites, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        const uintb highest = handle->arch->getDefaultCodeSpace()->getHighest();
        std::vector<JumpSleigh::Resume> resumes;
        for (size_t i = 0; i < count; ++i) {
            const JumpSleigh::Resume resume{sites[3 * i], sites[3 * i + 1], sites[3 * i + 2]};
            if (resume.site > highest || resume.target > highest)
                throw LowlevelError("Resume address exceeds the code space");
            if (resume.save > resume.site || resume.site - resume.save > maximumResumeDistance)
                throw LowlevelError("A resume's call is not behind its setjmp");
            resumes.push_back(resume);
        }
        nativeMutation = true;
        handle->arch->jumpSleigh().unplaced = std::move(resumes);
        handle->arch->jumpSleigh().edges.clear();
    });
}

// Gives the cases of switches whose table Ghidra may not find or see the end of: for each the function's entry, the
// indirect jump, whether something bounds its index, the number of table entries and their targets in table order,
// `count` words in all. An entry that is
// no case has the jump's own address. They hold where Ghidra finds no table or other targets (giveSwitchCases).
// Replaces those given before, but a function decompiled with them keeps them.
const char *rampage_decomp_switch_cases(void *h, const uint64_t *words, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        const uintb highest = handle->arch->getDefaultCodeSpace()->getHighest();
        std::map<uintb, std::vector<rampage::ExtendedArchitecture::SwitchCases>> switches;
        for (size_t at = 0; at < count;) {
            if (count - at < 4 || words[at + 3] > count - at - 4) throw LowlevelError("Incomplete switch cases");
            const uint64_t *targets = words + at + 4;
            const size_t length = words[at + 3];
            if (length == 0 || length > maximumSwitchCases) throw LowlevelError("Unusable number of switch cases");
            if (words[at] > highest || words[at + 1] > highest
                || std::any_of(targets, targets + length, [&](uint64_t target) { return target > highest; }))
                throw LowlevelError("Switch case exceeds the code space");
            switches[words[at]].push_back({words[at + 1], words[at + 2] != 0, {targets, targets + length}});
            at += 4 + length;
        }
        nativeMutation = true;
        handle->arch->switchCases = std::move(switches);
    });
}

// Says that the function at `addr` dispatches a Thumb-1 switch: called with the index in r0 and the table of case offsets
// at its return address, it returns to the case. `kind` is the table's entry: 0 int8, 1 uint8, 2 int16, 3 uint16 (each in
// halfwords from the table), 4 int32 (bytes from the table, which starts at the next word). A call then reads as the
// indirect jump. ARM.cspec has fixups for these by name, but its int32 one does not do what libgcc's code does.
const char *rampage_decomp_switch_helper(void *h, uint64_t addr, uint32_t kind) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (kind > 4) throw LowlevelError("Unknown kind of switch helper");
        if (addr > handle->arch->getDefaultCodeSpace()->getHighest())
            throw LowlevelError("Switch helper exceeds the code space");
        nativeMutation = true;
        handle->arch->jumpSleigh().switchHelpers[addr] = kind;
    });
}

// Names the global at a data address that has no typed symbol, without locking its type or size. With `addressed`, the
// program's code makes the address, and a constant equal to it reads as `&name`.
const char *rampage_decomp_data_name(void *h, uint64_t addr, const char *name, uint8_t addressed) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (!identifier(name)) throw LowlevelError("Data name must be a C identifier");
        if (addr > handle->arch->getDefaultDataSpace()->getHighest())
            throw LowlevelError("Data name address exceeds the data space");
        NamedGlobalScope &scope = namedGlobals(handle);
        nativeMutation = true;
        scope.addLabel(addr, name);
        if (addressed != 0)
            handle->arch->addressedNames[addr] = name;
        else
            handle->arch->addressedNames.erase(addr);
    });
}

// Registers known strings, `count` (address, length) pairs with each length counting its NUL, in one mutation: each
// reads as a string literal where a constant points into it, by name where its bytes are writable (see
// NamedGlobalScope::findContainer).
const char *rampage_decomp_strings(void *h, const uint64_t *pairs, size_t count, uint8_t integers,
                                   uint64_t integerFloor) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        AddrSpace *space = handle->arch->getDefaultDataSpace();
        if (count != 0 && pairs == nullptr) throw LowlevelError("Missing string list");
        for (size_t index = 0; index < count; ++index) {
            uint64_t addr = pairs[2 * index];
            uint64_t length = pairs[2 * index + 1];
            if (length == 0 || length > 4096 || addr > space->getHighest() || length - 1 > space->getHighest() - addr)
                throw LowlevelError("String exceeds the data space or 4096 bytes");
        }
        NamedGlobalScope &scope = namedGlobals(handle);
        nativeMutation = true;
        for (size_t index = 0; index < count; ++index) scope.addString(pairs[2 * index], pairs[2 * index + 1]);
        handle->arch->stringIntegers = integers != 0;
        handle->arch->stringIntegerFloor = integerFloor;
    });
}

// Names the table of `slots` pointers, to code or text, at `addr` (see NamedGlobalScope::addPointerTable).
const char *rampage_decomp_pointer_table(void *h, uint64_t addr, uint32_t slots, uint8_t code,
                                         const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        uintb highest = handle->arch->getDefaultDataSpace()->getHighest();
        uintb size = uintb(slots) * uintb(handle->arch->types->getSizeOfPointer());
        if (!identifier(name)) throw LowlevelError("Pointer table name must be a C identifier");
        if (slots == 0 || slots > 4096 || addr > highest || size - 1 > highest - addr)
            throw LowlevelError("Pointer table exceeds the data space or 4096 slots");
        NamedGlobalScope &scope = namedGlobals(handle);
        nativeMutation = true;
        scope.addPointerTable(addr, {int4(slots), code != 0, name});
    });
}

// Names unnamed globals in [first, last] `<prefix>_<hex address>`.
const char *rampage_decomp_data_region(void *h, uint64_t first, uint64_t last, const char *prefix) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (!identifier(prefix)) throw LowlevelError("Data region prefix must be a C identifier");
        if (first > last || last > handle->arch->getDefaultDataSpace()->getHighest())
            throw LowlevelError("Data region exceeds the data space");
        NamedGlobalScope &scope = namedGlobals(handle);
        nativeMutation = true;
        scope.addRegion(first, last, prefix);
    });
}

// Marks [first, last] of the data space volatile, as memory-mapped registers are: their loads and stores are never
// merged, forwarded or removed. Symbols added in the range afterwards take the property.
const char *rampage_decomp_volatile_range(void *h, uint64_t first, uint64_t last) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        AddrSpace *space = handle->arch->getDefaultDataSpace();
        if (first > last || last > space->getHighest()) throw LowlevelError("Volatile range exceeds the data space");
        nativeMutation = true;
        handle->arch->symboltab->setPropertyRange(Varnode::volatil, Range(space, first, last));
    });
}

// Sets or clears the read-only property of [first, last] of the data space, which decides (with read-only folding)
// whether a load from it folds into the bytes it reads. Symbols added in the range afterwards take the property.
const char *rampage_decomp_read_only_range(void *h, uint64_t first, uint64_t last, uint8_t read_only) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        AddrSpace *space = handle->arch->getDefaultDataSpace();
        if (first > last || last > space->getHighest()) throw LowlevelError("Read-only range exceeds the data space");
        nativeMutation = true;
        Range range(space, first, last);
        if (read_only != 0) {
            handle->arch->symboltab->setPropertyRange(Varnode::readonly, range);
        } else {
            handle->arch->symboltab->clearPropertyRange(Varnode::readonly, range);
        }
    });
}

// Registers one MSVC vftable for virtual call resolution: its slots, its complete class (type descriptor
// address) and vfptr offset, and the NUL-separated type names whose pointers it serves at offset 0.
const char *rampage_decomp_virtual_table(void *h, uint64_t address, uint64_t complete, int64_t offset,
                                         const uint64_t *slots, size_t count, uint8_t truncated,
                                         const char *types, size_t typesLength) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        if (handle->vtables.size() >= 65536 || count > 1024) throw LowlevelError("Too many vftables or slots");
        size_t index = handle->vtables.size();
        VirtualTable table{address, complete, offset, std::vector<uintb>(slots, slots + count), truncated != 0};
        handle->vtablesBySubobject.emplace(std::make_pair(table.complete, table.offset), index);
        for (uintb slot : table.slots) {
            auto &members = handle->vtablesByMember[slot];
            if (std::find(members.begin(), members.end(), index) == members.end()) members.push_back(index);
        }
        size_t start = 0;
        for (size_t at = 0; at <= typesLength; ++at) {
            if (at != typesLength && types[at] != '\0') continue;
            if (at > start) handle->vtablesByType[std::string(types + start, at - start)].push_back(index);
            start = at + 1;
        }
        handle->vtables.push_back(std::move(table));
    });
}

// Names a virtual call target in the comments of the virtual call pass.
const char *rampage_decomp_virtual_name(void *h, uint64_t address, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) { handle->virtualNames[address] = name; });
}

// Folds loads from read-only mappings into their values (Ghidra's "respect read-only flags"): an ARM
// literal-pool word then reads as the address or constant it holds, not as a variable.
const char *rampage_decomp_fold_read_only(void *h, uint8_t enabled) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) { handle->arch->readonlypropagate = enabled != 0; });
}

// Makes the prototype model `model` of the compiler specification the default for functions without their own, as
// Xtensa call0 code needs (`__call0`; the cspec's default is the windowed ABI). An unknown model fails.
const char *rampage_decomp_default_prototype(void *h, const char *model) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        ProtoModel *found = handle->arch->getModel(model != nullptr ? model : "");
        if (found == nullptr) throw LowlevelError("unknown prototype model");
        handle->arch->setDefaultModel(found);
    });
}

// Gives every decompiled function's entry known register values, as Ghidra's analysis records them for MIPS PIC
// code: `address` (MIPS `t9`) holds the entry's own address and `constant` (MIPS `gp`) holds `value`, so
// `lui/addiu/addu $gp, ..., $t9` folds to the global pointer and GOT loads to their entries. An empty name sets
// nothing.
const char *rampage_decomp_entry_registers(void *h, const char *address, const char *constant, uint64_t value) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        std::string addressName = address != nullptr ? address : "";
        std::string constantName = constant != nullptr ? constant : "";
        // Unknown registers fail here, not in the middle of a decompilation.
        if (!addressName.empty()) handle->arch->translate->getRegister(addressName);
        VarnodeData constantRegister{nullptr, 0, 0};
        if (!constantName.empty()) constantRegister = handle->arch->translate->getRegister(constantName);
        handle->entryAddressRegister = addressName;
        handle->arch->globalPointerRegister = constantRegister;
        handle->arch->globalPointer = constantName.empty() ? 0 : value & calc_mask(int4(constantRegister.size));
        const bool table = handle->arch->selectedLanguage().compare(0, 8, "PowerPC:") == 0 && constantRegister.size == 8;
        handle->arch->jumpSleigh().tableRegister = table ? constantRegister : VarnodeData{nullptr, 0, 0};
        handle->arch->jumpSleigh().table = handle->arch->globalPointer;
    });
}

// Says that `name` holds `value` in the functions at `entries`, `count` addresses in ascending order: the register a
// PLT stub of 32-bit x86 reaches the offset table through, which its caller sets. Replaces those given before.
const char *rampage_decomp_stub_register(void *h, const char *name, uint64_t value, const uint64_t *entries,
                                         size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        checkEntries(handle, entries, count);
        TrackedContext tracked;
        tracked.loc = handle->arch->translate->getRegister(name != nullptr ? name : "");
        tracked.val = value & calc_mask(int4(tracked.loc.size));
        for (const uintb entry : handle->stubEntries) {  // What a decompilation recorded there
            const Address first(handle->arch->getDefaultCodeSpace(), entry);
            handle->arch->context->createSet(first, first + 1);
        }
        handle->stubRegister = tracked;
        handle->stubEntries.assign(entries, entries + count);
    });
}

// Records the entry register values for the function at `entry`, before its flow is followed.
void trackEntryRegisters(Handle *handle, const Address &entry) {
    const bool stub =
        std::binary_search(handle->stubEntries.begin(), handle->stubEntries.end(), entry.getOffset());
    if (handle->entryAddressRegister.empty() && handle->arch->globalPointerRegister.space == nullptr && !stub) return;
    Architecture *arch = handle->arch;
    Address end = entry + 1;
    TrackedSet &set = arch->context->createSet(entry, end);
    if (!handle->entryAddressRegister.empty()) {
        TrackedContext tracked;
        tracked.loc = arch->translate->getRegister(handle->entryAddressRegister);
        tracked.val = entry.getOffset();
        set.push_back(tracked);
    }
    if (handle->arch->globalPointerRegister.space != nullptr) {
        TrackedContext tracked;
        tracked.loc = handle->arch->globalPointerRegister;
        tracked.val = handle->arch->globalPointer;
        set.push_back(tracked);
    }
    if (stub) set.push_back(handle->stubRegister);
}

// Opts in to callee register-effect inference (inferCalleeEffects) and callee prototype derivation
// (deriveCalleePrototypes) before each decompilation.
const char *rampage_decomp_callee_inference(void *h, uint8_t effects, uint8_t prototypes) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        handle->inferCalleeEffects = effects != 0;
        handle->deriveCalleePrototypes = prototypes != 0;
    });
}

// Makes the ARM specification's model for soft-float code, whose floats go in core registers, the default. Only before
// any function is registered: each takes the default model of its time.
const char *rampage_decomp_core_register_floats(void *h) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        auto model = handle->arch->protoModels.find("__stdcall_softfp");
        if (model == handle->arch->protoModels.end()) throw LowlevelError("No model for floats in core registers");
        nativeMutation = true;
        handle->arch->setDefaultModel(model->second);
    });
}

// Whether an input or argument in a float-class argument register that nothing else types is a float: only for a
// hard-float ABI the caller established (ExtendedArchitecture::floatRegisterTyping).
const char *rampage_decomp_float_registers(void *h, uint8_t enabled) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) { handle->arch->floatRegisterTyping = enabled != 0; });
}

// An engine that decompiles a function again is told the same again.
void addOnce(std::vector<VarnodeData> &registers, const VarnodeData &storage) {
    if (std::find(registers.begin(), registers.end(), storage) == registers.end()) registers.push_back(storage);
}

// Records that callers of the function at `entry` read `name` after the call before anything writes it: it holds the
// function's result, also where the function's own code stores the same value (RecoverResult).
// Only the function's own decompilation sees it, so what callee inference keeps stays (`mutate` would reset it).
const char *rampage_decomp_result_register(void *h, uint64_t entry, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch == nullptr || handle->poisoned) return "Decompiler handle is unavailable";
    try {
        VarnodeData storage = handle->arch->translate->getRegister(name);
        addOnce(handle->arch->results[entry], storage);
        return nullptr;
    } catch (const LowlevelError &error) {
        return setError(handle, error.explain.c_str());
    } catch (...) {
        return setError(handle, "Result register could not be recorded");
    }
}

// Records that every caller of the function at `entry` is known and none reads what it leaves in `name`: a call's
// result that is still there at its end is not its own result (RecoverResult). Seen as rampage_decomp_result_register
// is.
const char *rampage_decomp_ignored_result(void *h, uint64_t entry, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch == nullptr || handle->poisoned) return "Decompiler handle is unavailable";
    try {
        VarnodeData storage = handle->arch->translate->getRegister(name);
        addOnce(handle->arch->ignored[entry], storage);
        return nullptr;
    } catch (const LowlevelError &error) {
        return setError(handle, error.explain.c_str());
    } catch (...) {
        return setError(handle, "Ignored result could not be recorded");
    }
}

// The flags with which `open` takes a mode on the image's system (O_CREAT and O_TMPFILE); 0 where that is not known.
void rampage_decomp_mode_flags(void *h, uint32_t flags) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch != nullptr) handle->arch->modeFlags = flags;
}

// Types unlocked recovered parameters from their own dereferences (rampage::derivedParameterType).
const char *rampage_decomp_parameter_evidence(void *h, uint8_t enabled) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) { handle->parameterEvidence = enabled != 0; });
}

// Groups the parameter at `entry`'s storage (`space`, `offset`, `size`) into the class `name` of `classSize` bytes
// with `count` fields (`offsets`, `sizes`, `kinds` as rampage::ClassField::Kind, and `targets`, the class a pointer
// field points to or null): it is typed with the class's shared structure (classParameterType).
const char *rampage_decomp_class_parameter(void *h, uint64_t entry, const char *space, uint64_t offset, uint32_t size,
                                           const char *name, uint32_t classSize, const uint32_t *offsets,
                                           const uint32_t *sizes, const uint32_t *kinds,
                                           const char *const *targets, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        if (count > 4096 || classSize > (1u << 24)) throw LowlevelError("class layout is too large");
        rampage::ClassLayout layout{name, int4(classSize), {}};
        for (size_t i = 0; i < count; ++i) {
            if (kinds[i] > rampage::ClassField::floating) throw LowlevelError("unknown class field kind");
            layout.fields.push_back({int4(offsets[i]), int4(sizes[i]), rampage::ClassField::Kind(kinds[i]),
                                     targets[i] == nullptr ? std::string() : std::string(targets[i])});
        }
        handle->classParameters[{entry, space, offset, int4(size)}] = std::move(layout);
    });
}

// Parses C declarations (typedefs, prototypes) into the program's type database, so matching functions get
const char *rampage_decomp_global(void *h, uint64_t addr, const char *text) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        std::string name;
        std::string declaration(text);
        std::string word;
        for (size_t index = 0; index <= declaration.size(); ++index) {
            unsigned char character = index == declaration.size() ? 0 : declaration[index];
            if (std::isalnum(character) || character == '_') { word.push_back(character); continue; }
            if (word == "extern" || word == "typedef" || word == "static" || word == "volatile" || word == "const"
                || word == "auto" || word == "register" || word == "restrict")
                throw LowlevelError("Global qualifiers and storage classes are not supported");
            word.clear();
        }
        size_t last = declaration.find_last_not_of(" \t\r\n");
        if (last != std::string::npos && declaration[last] == ';') declaration.erase(last);
        nativeMutation = true;
        Datatype *type = rampage::declaredType(handle->arch, declaration, name);
        if (name.empty() || type->getMetatype() == TYPE_CODE || type->getSize() <= 0 || type->getSize() > 1048576)
            throw LowlevelError("Global requires a named, sized data declaration");
        Address address(handle->arch->getDefaultDataSpace(), addr);
        if (uintb(type->getSize() - 1) > address.getSpace()->getHighest() - addr)
            throw LowlevelError("Global declaration exceeds address space");
        if (!handle->arch->dataRange(addr, type->getSize()))
            throw LowlevelError("Global requires a fully mapped non-executable data range");
        Scope *scope = handle->arch->symboltab->getGlobalScope();
        std::vector<Symbol *> named;
        scope->queryByName(name, named);
        if (!named.empty()) throw LowlevelError("Global name is already registered");
        if (scope->findOverlap(address, type->getSize()) != nullptr)
            throw LowlevelError("Global declaration overlaps an existing symbol");
        // A named, typed global reads by its name, not folded into its bytes as other read-only data is. The symbol
        // takes the range's properties when it is added, so clear them first.
        Range range(address.getSpace(), addr, addr + uintb(type->getSize()) - 1);
        handle->arch->symboltab->clearPropertyRange(Varnode::readonly, range);
        SymbolEntry *entry = scope->addSymbol(name, type, address, Address());
        scope->setAttribute(entry->getSymbol(), Varnode::typelock | Varnode::namelock);
    });
}

// Parses C declarations (typedefs, prototypes) into the program's type database, so matching functions get
// signatures and their arguments are typed. Returns an error string on a parse failure, else null.
const char *rampage_decomp_parse_c(void *h, const char *text) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->poisoned) return "Decompiler handle is unavailable";
    if (handle->arch == nullptr || text == nullptr) return nullptr;
    return mutate(handle, [&](bool &nativeMutation) {
        nativeMutation = true;
        rampage::declare(handle->arch, text);
    });
}

const char *rampage_decomp_parse_type_library(void *h, const char *text, uint32_t packing,
                                            const char **json, size_t *length) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (json == nullptr || length == nullptr || text == nullptr) return "Invalid type library input";
    *json = nullptr;
    *length = 0;
    const char *error = mutate(handle, [&](bool &nativeMutation) {
        nativeMutation = true;
        auto names = rampage::type_library::parse(handle->arch, text, packing, handle->typePacking);
        handle->typeResult = rampage::type_library::inventory(handle->arch, &names, handle->typePacking);
    });
    if (error != nullptr) {
        handle->poisoned = true;
        handle->tokens.clear();
        handle->results.clear();
        return error;
    }
    *json = handle->typeResult.c_str();
    *length = handle->typeResult.size();
    return nullptr;
}

const char *rampage_decomp_type_inventory(void *h, const char *name, const char **json, size_t *length) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (json == nullptr || length == nullptr) return "Invalid type query output";
    *json = nullptr;
    *length = 0;
    if (handle == nullptr || handle->arch == nullptr || handle->poisoned) return "Decompiler handle is unavailable";
    try {
        std::vector<std::string> names;
        if (name != nullptr) names.emplace_back(name);
        handle->typeResult = rampage::type_library::inventory(handle->arch,
            name == nullptr ? nullptr : &names, handle->typePacking);
        *json = handle->typeResult.c_str();
        *length = handle->typeResult.size();
        return nullptr;
    } catch (const LowlevelError &error) {
        return setError(handle, error.explain.c_str());
    } catch (...) {
        return setError(handle, "Type inventory inspection failed");
    }
}

const char *rampage_decomp_local_variables(void *h, uint64_t function,
                                         const rampage::NativeLocalOverride *records, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        nativeMutation = true; // Parsing can intern types, even if the pending batch is refused.
        auto overrides = rampage::prepareLocals(handle->arch, records, count);
        if (count == 0) handle->localOverrides.erase(function);
        else handle->localOverrides[function] = std::move(overrides);
        handle->tokens.clear();
        handle->results.clear();
    });
}

const char *rampage_decomp_type_hints(void *h, uint64_t function,
                                    const rampage::NativeTypeHint *records, size_t count) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        nativeMutation = true;
        auto hints = rampage::prepareTypeHints(handle->arch, records, count);
        if (count != 0 && handle->typeHints.count(function) == 0 && handle->typeHints.size() >= 32)
            throw LowlevelError("Native type hint functions exceed 32");
        if (count == 0) handle->typeHints.erase(function);
        else handle->typeHints[function] = std::move(hints);
        handle->calleeTypeShapes.clear();
        handle->tokens.clear();
        handle->results.clear();
    });
}

// Internal native regression bridge: no public Rust API or worker operation exposes this helper.
const char *rampage_decomp_test_hint_input_identity(void *h, uint64_t function) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        nativeMutation = true;
        Funcdata *fd = handle->arch->symboltab->getGlobalScope()->queryFunction(
            Address(handle->arch->getDefaultCodeSpace(), function));
        if (fd != nullptr) {
            // mutate() cleared the analysis.
            AddrSpace *code = handle->arch->getDefaultCodeSpace();
            rampage::followFlow(*fd, Address(code, 0), Address(code, code->getHighest()));
            handle->arch->allacts.getCurrent()->reset(*fd);
            handle->arch->allacts.getCurrent()->perform(*fd);
        }
        if (fd == nullptr || !fd->isProcComplete() || fd->getFuncProto().numParams() == 0)
            throw LowlevelError("Native hint identity regression requires a recovered input");
        const auto *parameter = fd->getFuncProto().getParam(0);
        Varnode *input = fd->findVarnodeInput(parameter->getSize(), parameter->getAddress());
        Datatype *hint = handle->arch->types->findByName("HintState");
        if (input == nullptr || hint == nullptr)
            throw LowlevelError("Native hint identity regression setup is incomplete");
        hint = handle->arch->types->getTypePointer(input->getSize(), hint,
            handle->arch->getDefaultDataSpace()->getWordSize());
        try {
            // The selector intentionally has unrestricted use ranges. The later RDI definition has
            // the same storage and width but no symbol mapping: it must not inherit an input hint.
            rampage::TypeHintContext context{{}, nullptr};
            context.own.push_back({{input->getAddr(), input->getSize(), {}, "", hint}, false, true});
            handle->arch->setInferenceHint(fd, rampage::nativeInferenceHint, &context);
            bool identityPreserved = rampage::InferenceHintIdentityProbe::check(*fd, input, hint);
            handle->arch->setInferenceHint(fd, nullptr, nullptr);
            if (!identityPreserved)
                throw LowlevelError("Unmapped register reuse acquired an unrelated parameter hint");
        } catch (...) {
            handle->arch->setInferenceHint(fd, nullptr, nullptr);
            handle->arch->clearAnalysis(fd);
            throw;
        }
        handle->arch->clearAnalysis(fd);
        handle->tokens.clear();
        handle->results.clear();
    });
}

// Read-only: do not route assertion failures through the mutation/poisoning path. Publish no partial layout.
const char *rampage_decomp_inspect_layout(void *h, const char *name, size_t nameLength, PlainLayout *output) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle == nullptr || handle->arch == nullptr || handle->poisoned) return "Decompiler handle is unavailable";
    if (output == nullptr || name == nullptr || !layoutIdentifier(name, nameLength))
        return "Invalid plain-struct layout input";
    try {
        PlainLayout result = inspectPlainLayout(handle->arch, string(name, nameLength));
        *output = result;
        handle->error.clear();
        handle->fallbackError = false;
        return nullptr;
    } catch (const LowlevelError &error) {
        if (error.explain.size() > 512 || std::any_of(error.explain.begin(), error.explain.end(),
            [](unsigned char ch) { return ch == 0 || ch > 127; }))
            return setError(handle, "Plain-struct layout inspection failed with an invalid native error");
        return setError(handle, error.explain.c_str());
    } catch (...) {
        return setError(handle, "Plain-struct layout inspection failed");
    }
}

const char *rampage_decomp_error(void *h) noexcept {
    return handleError(static_cast<Handle *>(h));
}

uint64_t rampage_decomp_import_target(void *h, uint64_t slot) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch == nullptr || handle->poisoned) return 0;
    auto found = handle->imports.find(slot);
    return found == handle->imports.end() ? 0 : found->second->getRefAddr().getOffset();
}

const char *rampage_decomp_assert_named_shape(void *h, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle == nullptr || handle->arch == nullptr || handle->poisoned)
        return "Decompiler handle is unavailable";
    try {
        Datatype *type = name == nullptr ? nullptr : handle->arch->types->findByName(name);
        if (type == nullptr) throw LowlevelError("Named assertion type does not exist");
        rampage::type_library::assertCompleteGraph(type);
        return nullptr;
    } catch (const LowlevelError &error) {
        return setError(handle, error.explain.c_str());
    } catch (...) {
        return setError(handle, "Named assertion native shape validation failed");
    }
}

const char *rampage_decomp_assert_type_model(void *h, const char *language,
        uint8_t pointerSize, uint8_t intSize, uint8_t longSize) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle == nullptr || handle->arch == nullptr || handle->poisoned)
        return "Decompiler handle is unavailable";
    if (language == nullptr || handle->arch->selectedLanguage() != language
        || handle->arch->types->getSizeOfPointer() != pointerSize
        || handle->arch->types->getSizeOfInt() != intSize
        || handle->arch->types->getSizeOfLong() != longSize)
        return "Named type assertion target/compiler organization mismatch";
    return nullptr;
}

void rampage_decomp_data_organization(void *h, int32_t *pointerSize, int32_t *intSize, int32_t *longSize) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    *pointerSize = *intSize = *longSize = 0;
    if (handle->arch == nullptr || handle->poisoned) return;
    *pointerSize = handle->arch->types->getSizeOfPointer();
    *intSize = handle->arch->types->getSizeOfInt();
    *longSize = handle->arch->types->getSizeOfLong();
}

// The context variable that selects a language's alternate instruction set: ARM's TMode (Thumb) or MIPS's
// ISA_MODE (MIPS16e, as the bundled processor specification sets RELP). Null when the language has neither.
static const char *alternateIsaVariable(Architecture *arch) {
    if (arch == nullptr || arch->context == nullptr) return nullptr;
    for (const char *name : {"TMode", "ISA_MODE"}) {
        try {
            arch->context->getVariable(name, Address(arch->getDefaultCodeSpace(), 0));
            return name;
        } catch (const LowlevelError &) {}
    }
    return nullptr;
}

const char *rampage_decomp_set_modes(void *h, size_t count, const uint64_t *addresses, const uint8_t *thumb) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        const char *variable = alternateIsaVariable(handle->arch);
        if (variable == nullptr) return;
        for (size_t i = 0; i < count; ++i) {
            Address address(handle->arch->getDefaultCodeSpace(), addresses[i]);
            nativeMutation = true;
            handle->arch->context->setVariable(variable, address, thumb[i] != 0 ? 1 : 0);
        }
    });
}

// Decompiles the function at `addr` to C. When `thumb` is set and the target has an alternate instruction set
// (ARM's TMode, MIPS's ISA_MODE), the function is decoded in it: Thumb or MIPS16e. Returns a malloc'd string the
// caller frees, or null on failure.
char *rampage_decomp_function(void *h, uint64_t addr, const char *name, uint8_t thumb) noexcept;
void rampage_decomp_set_time_limit(void *h, uint64_t milliseconds) noexcept;
uint8_t rampage_decomp_usable(void *h) noexcept;

static char *decompileFunction(void *h, uint64_t addr, const char *name, uint8_t thumb) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle->arch == nullptr || handle->poisoned) return nullptr;
    MemArchitecture *arch = handle->arch;
    Funcdata *fd = nullptr;
    std::vector<rampage::SavedLocal> savedLocals;
    rampage::TypeHintContext hintContext{{}, nullptr};
    hintContext.locals = &savedLocals;
    // Only top-level decompilations derive parameter types. A callee analysed as another function's context can see
    // other accesses than its own decompilation does, and a structure it synthesized would stay in the engine's
    // type store under the name the later decompilation wants: output would depend on what was decompiled before.
    hintContext.deriveParameters = handle->parameterEvidence && !handle->preparingTypeHintContext;
    hintContext.classes = &handle->classParameters;
    bool nativeMutation = false;
    handle->tokens.clear();
    handle->results.clear();
    arch->consumedWanted = false;
    try {
        Address entry(arch->getDefaultCodeSpace(), addr);
        if (const char *variable = alternateIsaVariable(arch)) {
            nativeMutation = true;
            arch->context->setVariable(variable, entry, thumb != 0 ? 1 : 0);
        }
        nativeMutation = true;
        arch->resultWanted = false;
        handle->arch->resetTranslationCache();
        // With vftables, every derived lock and verdict is put back before each top-level decompilation. Without,
        // each is a property of the function it is about (deriveLocked), kept for the engine's life; only the locks
        // set aside for the last decompilation go back on.
        if (!handle->preparingTypeHintContext) dropTemporaryFunctions(handle);
        if (handle->vtables.empty()) relockAside(handle);
        else if (!handle->preparingTypeHintContext) resetCalleeInference(handle);
        forgetDiscovered(handle, true);
        if (!handle->preparingTypeHintContext && !handle->virtualTouched.empty()) clearVirtualCalls(handle);
        Scope *global = arch->symboltab->getGlobalScope();
        fd = global->queryFunction(entry);
        if (fd == nullptr) {
            string funcname = (name != nullptr && name[0] != '\0') ? name : "";
            if (funcname.empty()) arch->nameFunction(entry, funcname);
            // A new function is a call target, and a branch target that ends other functions' derivable flow.
            // Where callee inference is kept, it is registered for this decompilation only (dropTemporaryFunctions),
            // and a callee context is never registered in the middle of another decompilation's verdicts.
            if (keepsInference(handle) && handle->preparingTypeHintContext)
                throw LowlevelError("Callee context is not a registered function");
            if (!handle->preparingTypeHintContext) resetCalleeInference(handle);
            fd = global->addFunction(entry, funcname)->getFunction();
            if (keepsInference(handle)) handle->temporaryFunctions.insert(addr);
        }
        handle->arch->setInferenceHint(fd, rampage::nativeInferenceHint, &hintContext);
        rampage::ExtendedArchitecture::CallHintScope callHint(
            *arch, {fd, rampage::nativeCallInferenceHint, &hintContext});
        trackEntryRegisters(handle, entry);
        arch->clearAnalysis(fd);
        // Clearing keeps the indirect calls an earlier decompilation resolved (FuncCallSpecs::deindirect). Direct from
        // the start, a call through a saved register would no longer count as a use of it, and what the function only
        // keeps in an argument register would read as an argument of the calls before.
        rampage::clearIndirectCalls(fd->getOverride());
        arch->callRegisters.erase(fd->getAddress());
        // The entry is not a lower flow bound: cold blocks and tail targets can precede it.
        Address low(arch->getDefaultCodeSpace(), 0);
        Address high(arch->getDefaultCodeSpace(), arch->getDefaultCodeSpace()->getHighest());
        for (uintb site : handle->tailCalls)
            fd->getOverride().insertFlowOverride(Address(arch->getDefaultCodeSpace(), site), Override::CALL_RETURN);
        const std::map<uintb, VarnodeData> results = jumpResults(handle, addr);
        if (!handle->preparingTypeHintContext) arch->oneFloatResult = oneFloatResults(handle, addr);
        relockAside(handle);
        CallerFactsScope jumps(handle, addr, results);
        ResolvedJumpsScope resolved(handle->arch, addr);
        arch->clearAnalysis(fd);
        rampage::followFlow(*fd, low, high);
        if (handle->inferCalleeEffects) inferCalleeEffects(handle, fd);
        CalleeView view;
        bool viewed = handle->deriveCalleePrototypes && handle->vtables.empty();
        if (handle->deriveCalleePrototypes) {
            view = deriveCalleePrototypes(handle, fd);
            if (viewed) applyView(handle, fd, view);
            rampage::followFlow(*fd, low, high);
        }
        if (!handle->preparingTypeHintContext) {
            handle->calleeTypeShapes.clear();
            std::set<uintb> needed;
            size_t edges = 0;
            // Follow native directed CALL edges before applying any hint context or local overrides.
            for (int4 i = 0; i < fd->numCalls(); ++i) {
                const auto *call = fd->getCallSpecs(i);
                const auto *op = call->getOp();
                const auto &target = call->getEntryAddress();
                if (op == nullptr || op->code() != CPUI_CALL || target.isInvalid()
                    || target.getOffset() == addr) continue;
                bool hinted = handle->typeHints.count(target.getOffset()) != 0;
                const auto *callee = global->queryFunction(target);
                bool knownOutput = callee != nullptr && callee->getFuncProto().isOutputLocked();
                bool returnContext = !knownOutput && handle->arch->backedCode(target.getOffset())
                    && rampage::boundedRawReturnSuffix(fd, call);
                if (!hinted && !returnContext) continue;
                if (++edges > 256) throw LowlevelError("Native callee hint call edges exceed 256");
                needed.insert(target.getOffset());
                if (needed.size() > 32) throw LowlevelError("Native callee return context functions exceed 32");
            }
            if (!needed.empty()) {
                arch->clearAnalysis(fd);
                handle->preparingTypeHintContext = true;
                try {
                    for (uintb target : needed) {
                        uint8_t contextThumb = 0;
                        if (const char *variable = alternateIsaVariable(arch)) {
                            try {
                                contextThumb = arch->context->getVariable(variable,
                                    Address(arch->getDefaultCodeSpace(), target)) != 0;
                            } catch (const LowlevelError &) {}
                        }
                        // This analyzes source bytes; it never executes the function being inspected.
                        char *contextText = rampage_decomp_function(h, target, nullptr, contextThumb);
                        if (contextText == nullptr) {
                            if (handle->typeHints.count(target) == 0 && !handle->poisoned && !handle->unsafeCleanup)
                                continue;
                            throw LowlevelError("Unsupported native callee hint context: " + handle->error);
                        }
                        free(contextText);
                    }
                } catch (...) {
                    handle->preparingTypeHintContext = false;
                    throw;
                }
                handle->preparingTypeHintContext = false;
                handle->tokens.clear();
                handle->results.clear();
                // The contexts saw their own views; this function sees its own again.
                if (viewed) {
                    relockAside(handle);
                    applyView(handle, fd, view);
                }
                rampage::followFlow(*fd, low, high);
            }
            hintContext.callees = &handle->calleeTypeShapes;
        }
        freshAnalysis(handle, fd);
        handle->analysed.insert(addr);
        OwnEffectsLifted ownEffects(handle, fd);
        arch->allacts.getCurrent()->reset(*fd);
        arch->resultEntry = addr;
        arch->resultWanted = !handle->preparingTypeHintContext;
        arch->consumedWanted = !handle->preparingTypeHintContext;
        arch->allacts.getCurrent()->perform(*fd);
        if (handle->firstRestarted && !rampage::hasDeadcodeDelays(fd->getOverride())) {
            arch->clearAnalysis(fd);
            hintContext.edges = 0;
            rampage::followFlow(*fd, low, high);
            arch->allacts.getCurrent()->reset(*fd);
            arch->allacts.getCurrent()->perform(*fd);
        }
        if (!handle->preparingTypeHintContext && !handle->vtables.empty())
            resolveVirtualCalls(handle, fd, low, high, hintContext);
        auto local = handle->localOverrides.find(addr);
        if (local != handle->localOverrides.end()) {
            rampage::applyLocals(fd, local->second, savedLocals);
            arch->clearAnalysis(fd);
            hintContext.edges = 0;
            rampage::followFlow(*fd, low, high);
            arch->allacts.getCurrent()->reset(*fd);
            arch->allacts.getCurrent()->perform(*fd);
            rampage::verifyLocals(fd, local->second, savedLocals);
        }
        auto hints = handle->typeHints.find(addr);
        if (hints != handle->typeHints.end()) {
            hintContext.own = rampage::resolveTypeHints(fd, hints->second, savedLocals);
            if (!hintContext.own.empty()) {
                arch->clearAnalysis(fd);
                hintContext.edges = 0;
                rampage::followFlow(*fd, low, high);
                arch->allacts.getCurrent()->reset(*fd);
                arch->allacts.getCurrent()->perform(*fd);
                rampage::verifyTypeHints(fd, hintContext.own, savedLocals);
                if (local != handle->localOverrides.end())
                    rampage::verifyLocals(fd, local->second, savedLocals);
            }
        }
        if (handle->preparingTypeHintContext) {
            const std::vector<rampage::TypeHint> empty;
            try {
                // Collected before the key exists: C++14 lets `map[addr] = collect(...)` insert first (GCC does), and
                // a throwing collection would leave an empty shape behind.
                rampage::CalleeTypeShape shape = rampage::collectCalleeTypeShape(fd,
                    hints == handle->typeHints.end() ? empty : hints->second, savedLocals);
                handle->calleeTypeShapes[addr] = std::move(shape);
            } catch (const LowlevelError &) {
                // Optional wrapper discovery is not a new admission rule for ordinary decompilation.
                // Explicitly requested hint contexts still refuse unsupported native shapes.
                if (hints != handle->typeHints.end()) throw;
            }
        }
        rampage::verifyCalleeTypeHints(fd, hintContext);
        handle->arch->setInferenceHint(fd, nullptr, nullptr);
        if (!handle->preparingTypeHintContext) recordCalls(handle, fd);
        if (!fd->getFuncProto().isOutputLocked() && tooLargeForResult(handle, addr))
            fd->warningHeader("A function this one ends with a jump to is too large to look for its result");
        LimitedOutput buffer;
        std::ostream out(&buffer);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        DetachOutput detach{handle->emitter};
        arch->print->setOutputStream(&out);
        arch->print->docFunction(fd);
        arch->print->setOutputStream(nullptr);
        nativeMutation = false;
        rampage::collectFlow(fd, handle->tokens);
        nativeMutation = true;
        handle->results = rampage::collectResults(fd, handle->externalSlots, &savedLocals, handle->systemCallEntries);
        nativeMutation = false;
        for (auto &token : handle->tokens) {
            if (!token.hasAddress || (token.kind != "call" && token.kind != "function")) continue;
            auto external = handle->externalSlots.find(token.address);
            if (external != handle->externalSlots.end()) token.address = external->second;
            if (handle->systemCallEntries.count(token.address) != 0) token.hasAddress = false;
        }
        nativeMutation = true;
        rampage::restoreLocals(fd->getScopeLocal(), savedLocals);
        nativeMutation = false;
        const std::string &text = buffer.str();
        char *result = static_cast<char *>(malloc(text.size() + 1));
        if (result == nullptr) {
            failDecompilation(handle, fd, "Could not allocate decompiler output", false);
            return nullptr;
        }
        memcpy(result, text.c_str(), text.size() + 1);
        handle->error.clear();
        handle->fallbackError = false;
        return result;
    } catch (const LowlevelError &err) {
        if (fd != nullptr) handle->arch->setInferenceHint(fd, nullptr, nullptr);
        try {
            if (fd != nullptr) rampage::restoreLocals(fd->getScopeLocal(), savedLocals);
        } catch (...) {
            handle->unsafeCleanup = true;
        }
        failDecompilation(handle, fd, err.explain.c_str(), true);
        return nullptr;
    } catch (const DecoderError &error) {
        if (fd != nullptr) handle->arch->setInferenceHint(fd, nullptr, nullptr);
        handle->unsafeCleanup |= nativeMutation;
        failDecompilation(handle, fd, error.explain.c_str(), false);
        return nullptr;
    } catch (const std::exception &error) {
        if (fd != nullptr) handle->arch->setInferenceHint(fd, nullptr, nullptr);
        handle->unsafeCleanup |= nativeMutation;
        failDecompilation(handle, fd, error.what(), false);
        return nullptr;
    } catch (...) {
        if (fd != nullptr) handle->arch->setInferenceHint(fd, nullptr, nullptr);
        handle->unsafeCleanup |= nativeMutation;
        failDecompilation(handle, fd, "Unexpected native decompiler exception", false);
        return nullptr;
    }
}

// Derived parameter types change how Ghidra merges variables, and in rare shapes its own symbol mapping then fails
// ("Unable to find unique hash for varnode"). A function whose recoverable decompilation fails with them is
// decompiled again without them, so the evidence never costs a decompilation.
uint8_t rampage_decomp_usable(void *h) noexcept {
    const Handle *handle = static_cast<const Handle *>(h);
    return handle->arch != nullptr && !handle->poisoned && !handle->unsafeCleanup ? 1 : 0;
}

void rampage_decomp_set_time_limit(void *h, uint64_t milliseconds) noexcept {
    static_cast<Handle *>(h)->timeLimitMs = milliseconds;
}

namespace {
// Arms ghidra::rampage_action_deadline for one call, never later than one already armed (a context decompilation
// nested in another keeps the outer limit), and puts back what it found however the call ends.
struct DeadlineScope {
    std::chrono::steady_clock::time_point previous = ghidra::rampage_action_deadline;
    explicit DeadlineScope(uint64_t milliseconds) {
        if (milliseconds != 0)
            ghidra::rampage_action_deadline =
                std::min(previous, std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds));
    }
    explicit DeadlineScope(std::chrono::steady_clock::time_point until) {
        ghidra::rampage_action_deadline = std::min(previous, until);
    }
    ~DeadlineScope() { ghidra::rampage_action_deadline = previous; }
    DeadlineScope(const DeadlineScope &) = delete;
    DeadlineScope &operator=(const DeadlineScope &) = delete;
};
}

namespace {
constexpr const char *searchUnfinished = "Looking for arguments calls leave out did not finish";

// A finished decompilation, kept while the function is decompiled again.
struct Decompiled {
    char *text;
    std::vector<rampage::Token> tokens;
    std::string results;
};

void putBack(Handle *handle, Decompiled &first) noexcept {
    handle->tokens = std::move(first.tokens);
    handle->results = std::move(first.results);
    handle->error.clear();
    handle->fallbackError = false;
}

// Puts a warning before the C, as Ghidra writes its own.
char *warn(Handle *handle, char *text, const char *message) noexcept {
    try {
        const std::string prefix = std::string("/* WARNING: ") + message + " */\n";
        const size_t length = strlen(text);
        char *result = static_cast<char *>(malloc(prefix.size() + length + 1));
        if (result == nullptr) return text;
        memcpy(result, prefix.data(), prefix.size());
        memcpy(result + prefix.size(), text, length + 1);
        free(text);
        for (rampage::Token &token : handle->tokens) {
            if (!token.hasSpan) continue;
            token.start += prefix.size();
            token.end += prefix.size();
        }
        return result;
    } catch (...) {
        return text;
    }
}

// Decompiles the function again with the arguments its calls left out (missingArguments), and returns that where it
// holds up (compareCalls), else `text`, the decompilation there already is: nothing that goes wrong here costs it. How
// much is done depends on the code's size alone; a time limit only ends it.
char *addMissingArguments(void *h, uint64_t addr, const char *name, uint8_t thumb, char *text) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    MemArchitecture *arch = handle->arch;
    Decompiled first{text, {}, {}};
    char *second = nullptr;
    bool limited = false, failed = false;
    try {
        const std::map<uintb, ArgumentBytes> missing = leftOut(handle);
        if (missing.empty()) return text;
        if (flowFacts(handle, addr).operations > argumentOperations) {
            limited = std::any_of(missing.begin(), missing.end(), [&](const auto &callee) {
                return arch->backedCode(callee.first)
                    && (flowFacts(handle, callee.first).reads & callee.second).any();
            });
            return limited ? warn(handle, text, "Function too large to look for arguments its calls leave out") : text;
        }
        const std::map<uintb, CallRecord> before = handle->calls;
        handle->firstCalls = before;
        const ArgumentBytes parameters = handle->parameters;
        first.tokens = handle->tokens;
        first.results = handle->results;
        arch->consumed.clear();
        arch->consumedAt.clear();
        arch->consumedWanted = arch->resultWanted = false;
        AddrSpace *code = arch->getDefaultCodeSpace();
        Funcdata *function = arch->symboltab->getGlobalScope()->queryFunction(Address(code, addr));
        const bool restarted = function != nullptr && rampage::hasDeadcodeDelays(function->getOverride());
        if (function != nullptr) arch->clearAnalysis(function);
        missingArguments(handle, missing, limited);
        for (const auto &[site, call] : before) {
            auto arguments = callArguments(handle, call);
            if (!arguments.empty()) arch->consumedAt[Address(code, site)] = std::move(arguments);
        }
        handle->firstRestarted = restarted;
        if (!arch->consumedAt.empty()) {
            // Calls refused in one round keep what they had in the next, and then nothing else about them changes.
            for (int4 round = 0; round < argumentRounds && second == nullptr; ++round) {
                char *next = decompileFunction(h, addr, name, thumb);
                handle->unsafeCleanup |= handle->argumentSearch == ArgumentSearch::Break;
                if (next == nullptr || handle->argumentSearch != ArgumentSearch::On) {
                    free(next);
                    failed = true;
                    break;
                }
                const Comparison result = compareCalls(handle, before, parameters);
                if (result.kept && result.added && !result.invented && result.wrong.empty()) {
                    second = next;
                    break;
                }
                free(next);
                // Reading a wide register whole for an argument can make Ghidra split it, and a call that returns in
                // it then has no result: such a function is better left as it was.
                if (!result.kept || !result.added) break;
                size_t refused = 0;
                for (uintb site : result.wrong) refused += arch->consumedAt.erase(Address(code, site));
                if (refused == 0) break;
            }
        }
    } catch (...) {
        // Interrupted while decompiling a callee, or out of memory.
        failed = true;
        try {
            Funcdata *function =
                arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), addr));
            if (function != nullptr) arch->clearAnalysis(function);
        } catch (...) {
            handle->unsafeCleanup = true;
        }
    }
    arch->consumed.clear();
    arch->consumedAt.clear();
    arch->consumedWanted = false;
    handle->firstCalls.clear();
    handle->firstRestarted = false;
    if (second != nullptr) {
        free(text);
        text = second;
    } else if (!first.results.empty() || !first.tokens.empty()) {
        putBack(handle, first);
    }
    if (failed) return warn(handle, text, searchUnfinished);
    if (limited) return warn(handle, text, "Callees too large to look for arguments calls to them leave out");
    return text;
}
}

char *rampage_decomp_function(void *h, uint64_t addr, const char *name, uint8_t thumb) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    DeadlineScope deadline(handle->timeLimitMs);
    char *text = decompileFunction(h, addr, name, thumb);
    if (!handle->parameterEvidence || handle->preparingTypeHintContext || handle->arch == nullptr
        || handle->poisoned || handle->unsafeCleanup)
        return text;
    if (text != nullptr) {
        if (!handle->deriveCalleePrototypes || !handle->vtables.empty()) return text;
        if (handle->argumentSearch == ArgumentSearch::Skipped) return warn(handle, text, searchUnfinished);
        DeadlineScope sooner(handle->argumentDeadline);
        return addMissingArguments(h, addr, name, thumb, text);
    }
    // Derived callee locks carry evidence types and were made under its tail-call rule: the retry derives its own,
    // and later decompilations derive theirs again, so no verdict crosses between the two modes.
    auto reset = [&]() {
        try {
            resetCalleeInference(handle);
            return true;
        } catch (...) {
            setError(handle, "Native callee inference could not be reset", true);
            return false;
        }
    };
    handle->parameterEvidence = false;
    if (reset()) text = decompileFunction(h, addr, name, thumb);
    handle->parameterEvidence = true;
    if (handle->poisoned) {
        free(text);
        return nullptr;
    }
    if (!reset() && text != nullptr) {
        free(text);
        text = nullptr;
    }
    return text;
}

// Whether calls' missing arguments are looked for (ArgumentSearch), and for how long from now at most (0: no limit).
// The time limit is for a caller that ends the process when its own runs out; the decompilation found first is kept.
void rampage_decomp_argument_search(void *h, uint8_t mode, uint64_t milliseconds) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    handle->argumentSearch = mode == 0 ? ArgumentSearch::Skipped
        : mode == 1                    ? ArgumentSearch::On
        : mode == 2                    ? ArgumentSearch::Fail
                                       : ArgumentSearch::Break;
    handle->argumentDeadline = milliseconds == 0
        ? std::chrono::steady_clock::time_point::max()
        : std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
}

size_t rampage_decomp_token_count(void *h) noexcept { return static_cast<Handle *>(h)->tokens.size(); }

const char *rampage_decomp_results(void *h) noexcept {
    const auto &results = static_cast<Handle *>(h)->results;
    return results.empty() ? nullptr : results.c_str();
}

const char *rampage_decomp_token(void *h, size_t index, const char **kind, uint64_t *address,
                               uint8_t *hasAddress) noexcept {
    const auto &tokens = static_cast<Handle *>(h)->tokens;
    *kind = nullptr; *address = 0; *hasAddress = 0;
    if (index >= tokens.size()) return nullptr;
    const auto &token = tokens[index];
    *kind = token.kind.c_str(); *address = token.address; *hasAddress = token.hasAddress ? 1 : 0;
    return token.text.c_str();
}

uint8_t rampage_decomp_token_span(void *h, size_t index, size_t *start, size_t *end) noexcept {
    if (start == nullptr || end == nullptr) return 0;
    *start = *end = 0;
    const auto &tokens = static_cast<Handle *>(h)->tokens;
    if (index >= tokens.size() || !tokens[index].hasSpan) return 0;
    *start = tokens[index].start;
    *end = tokens[index].end;
    return 1;
}

void rampage_decomp_free_string(char *s) noexcept { free(s); }

void rampage_decomp_close(void *h) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    if (handle == nullptr) return;
    // Unexpected exceptions can leave native ownership dangling; retain its borrowed token storage too.
    if (handle->unsafeCleanup) return;
    DeleteArchitecture()(handle->arch);
    try { delete handle; } catch (...) {}
}

} // extern "C"
