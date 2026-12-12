// A C ABI over Ghidra's decompiler library. One handle holds a SleighArchitecture with an in-memory image
// spanning the loaded program's executable segments, so many functions decompile from a single setup.

#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "loadimage.hh"
#include "funcdata.hh"
#include "printc.hh"
#include "grammar.hh"
#include "sleigh.hh"
#include "tokens.hh"
#include "results.hh"
#include "local_variables.hh"
#include "type_hints.hh"
#include "type_library.hh"

#include <cstdlib>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <functional>
#include <sstream>
#include <iterator>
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

// The global scope, naming globals that have no symbol. An address rampage knows a name for (a data symbol or the
// analyst's name) takes that name, and one inside a named memory region takes the region's prefix and its address
// (`ram_20000004`), where Ghidra's default spells only the space and a type letter (`iRam20000004`). Names only:
// types stay inferred, so nothing here locks a type or a size.
class NamedGlobalScope : public ScopeInternal {
    std::map<uintb, std::string> labels;
    std::map<uintb, std::pair<uintb, std::string>> regions;  // first byte -> (last byte, prefix)
    std::map<uintb, uintb> strings;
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

    // A known string's first byte, where no symbol holds it, gets a `char[]` symbol over the string, so a constant
    // pointing there prints as the string literal (ActionConstantPtr, RulePtrsubCharConstant), as an untyped or
    // integer call argument, a variadic argument or a store, rather than as an integer. The literal needs the bytes
    // read-only (Ghidra's own check); a string in writable memory (a copied RAM region) prints by its name.
    SymbolEntry *findContainer(const Address &addr, int4 size, const Address &usepoint) const override {
        SymbolEntry *entry = ScopeInternal::findContainer(addr, size, usepoint);
        if (entry != nullptr || strings.empty() || addr.getSpace() != glb->getDefaultDataSpace()) return entry;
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

// Mirrors RawBinaryArchitecture, but takes its bytes from a MemImage we own until init hands it over.
class MemArchitecture : public SleighArchitecture {
    MemImage *image;

    Scope *buildDatabase(DocumentStorage &store) override {
        symboltab = new Database(this, true);
        Scope *global = new NamedGlobalScope(this);
        symboltab->attachScope(global, nullptr);
        return global;
    }

    Translate *buildTranslator(DocumentStorage &store) override {
        // restoreFromSpec owns this pointer until initialization assigns Architecture::translate.
        return new Sleigh(loader, context);
    }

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
    }

public:
    MemArchitecture(const string &target, MemImage *img, ostream *estream)
        : SleighArchitecture("memory", target, estream), image(img) {}

    const string &selectedLanguage() const { return archid; }

    void resetTranslationCache() {
        const_cast<Sleigh *>(static_cast<const Sleigh *>(translate))->clearCache();
    }

    bool mapped(uintb address) const { return image->mapped(address); }
    bool dataRange(uintb address, uintb size) const {
        return image->dataRange(Address(getDefaultDataSpace(), address), size);
    }
    bool backedCode(uintb address) const { return image->backedCode(address); }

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

// What one function's raw p-code says, read once from a scratch copy of its flow (flowFacts): whether anything it
// does is hidden from its own p-code (an indirect call or jump, a supervisor call, a call outside the code space,
// bad or unimplemented code), whether its flow runs into another function (a tail call or fall-through), the
// processor registers it writes itself, and its direct call targets in address order.
struct FlowFacts {
    bool unknown = false;
    bool foreign = false;
    std::vector<VarnodeData> own;
    std::vector<uintb> calls;
    // Functions it enters by a jump (tail calls), which its flow follows.
    std::vector<uintb> tails;
    // `calls` and `tails` without repeats or calls to itself.
    std::vector<uintb> callees;
};

struct Handle {
    MemArchitecture *arch = nullptr;
    rampage::TokenEmitter *emitter = nullptr;
    std::string error;
    uintb nextExternal = 0;
    std::map<uintb, ExternRefSymbol *> imports;
    std::map<uintb, uintb> externalSlots;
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
    // entry's own address (MIPS PIC `t9`) and one holding a constant (MIPS `gp`). Empty names track nothing.
    std::string entryAddressRegister;
    std::string entryConstantRegister;
    uintb entryConstant = 0;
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
        return obtainContext(address, ParserContext::disassembly)->hasContextCommits();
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
        if (index >= decodeMaxOps) op = DecodeOp{};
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
// callees were derived in the same request. Where callee inference is kept, every analysis (a top-level one, a
// callee derivation) starts without them, as Ghidra's own decompiler starts each function from the program's
// symbols. Clears the kept analyses that could refer to them first; `record` says whether to record the next ones.
void forgetDiscovered(Handle *handle, bool record) {
    if (!keepsInference(handle)) return;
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

// Readies `function` for an analysis that starts as on a fresh engine where callee inference is kept: no discovered
// globals, and no memory of a previous analysis reaching Ghidra's type propagation limit (Funcdata::clear keeps it,
// and a second analysis would then skip the propagation passes the first ran).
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

void freshAnalysis(Handle *handle, Funcdata *function) {
    if (!keepsInference(handle)) return;
    forgetDiscovered(handle, true);
    function->clearTypeRecoveryExceeded();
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
    try {
        Funcdata scratch("rampage_callee_writes", "rampage_callee_writes", global, start, nullptr);
        scratch.followFlow(Address(code, 0), Address(code, code->getHighest()));
        facts.unknown = scratch.hasUnimplemented() || scratch.hasBadData();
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
                if (target.getSpace() != code) facts.unknown = true;
                else facts.calls.push_back(target.getOffset());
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
    } catch (const LowlevelError &) {
        facts.unknown = true;
    }
    std::vector<uintb> reached(facts.calls);
    reached.insert(reached.end(), facts.tails.begin(), facts.tails.end());
    for (uintb target : reached)
        if (target != entry && std::find(facts.callees.begin(), facts.callees.end(), target) == facts.callees.end())
            facts.callees.push_back(target);
    return handle->flowFacts.emplace(entry, std::move(facts)).first->second;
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
        callee->getFuncProto().overrideEffects(preserved);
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
        function->getFuncProto().clearEffectOverrides();
    }
    ~OwnEffectsLifted() {
        if (overrides == nullptr) return;
        try {
            function->getFuncProto().overrideEffects(*overrides);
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
    if (function->hasUnimplemented() || function->hasBadData()) return false;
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

// Decompiles `function` (whose callees are all locked), then locks its inputs to the prototype that recovers,
// keeping the prototype it had before to put back. Returns the locked pieces.
PrototypePieces lockDerivedPrototype(Handle *handle, Funcdata *function) {
    Architecture *arch = handle->arch;
    AddrSpace *code = arch->getDefaultCodeSpace();
    function->followFlow(Address(code, 0), Address(code, code->getHighest()));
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
    function->setInferenceHint(rampage::nativeInferenceHint, &evidence);
    try {
        arch->allacts.getCurrent()->reset(*function);
        arch->allacts.getCurrent()->perform(*function);
    } catch (...) {
        function->setInferenceHint(nullptr, nullptr);
        throw;
    }
    function->setInferenceHint(nullptr, nullptr);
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
        // The value is only saved: stored into the stack frame, or copied to a stack slot (directly, or as the value an
        // INDIRECT carries into it across a call that may read the area through `va_list`) that is never read back.
        std::function<bool(const Varnode *, int4)> unread = [&](const Varnode *value, int4 depth) {
            return depth < 16 && std::all_of(value->beginDescend(), value->endDescend(), [&](const PcodeOp *op) {
                return op->code() == CPUI_INDIRECT && op->getIn(0) == value && op->getOut() != nullptr
                    && unread(op->getOut(), depth + 1);
            });
        };
        auto stackAddress = [](const Varnode *pointer) {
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
        bool stored = saved(input, 0);
        if (stored) ++savedOnly;
    }
    if (savedOnly >= 2) {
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
        function->followFlow(low, high);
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
    proto.clearEffectOverrides();
    auto effects = handle->effectOverrides.find(entry);
    if (effects != handle->effectOverrides.end()) proto.overrideEffects(effects->second);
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
        if (function != nullptr) function->getFuncProto().clearEffectOverrides();
    }
    handle->derivedRestore.clear();
    handle->effectOverrides.clear();
    handle->effectsApplied.clear();
    handle->calleeWrites.clear();
    handle->unknownWrites.clear();
    handle->limitedWrites.clear();
    handle->flowFacts.clear();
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
    // `this` is RCX on x64 and ECX (__thiscall) on x86, recovered as a parameter or not. On x86 a method that
    // never reads ECX recovers its first stack argument as parameter 0, which is not `this`; a stack `this` is
    // taken only from a locked __stdcall prototype (a COM method the analyst declared).
    const FuncProto &proto = function->getFuncProto();
    bool self = false;
    if (shape.object->getSpace()->getType() == IPTR_PROCESSOR) {
        std::string name = handle->arch->translate->getRegisterName(shape.object->getSpace(),
            shape.object->getOffset(), shape.object->getSize());
        self = name == "ECX" || name == "RCX";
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
    // A target that never reads `this` derives no parameter for it, but the call still passes it. On x64 that is
    // RCX, the first parameter. On x86 it is ECX under __thiscall, but a COM __stdcall method takes it on the
    // stack; leave those to the call site's own __thiscall check (resolveVirtualCalls).
    int4 width = arch->getDefaultDataSpace()->getAddrSize();
    bool passesThis = false;
    if (!agreed->intypes.empty()) {
        Funcdata *first = global->queryFunction(Address(code, targets.front()));
        const Address &storage = first->getFuncProto().getParam(0)->getAddress();
        std::string name = arch->translate->getRegisterName(storage.getSpace(), storage.getOffset(), width);
        passesThis = name == "ECX" || name == "RCX";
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
        function->followFlow(low, high);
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
    memset(result, 0, sizeof(*result));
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
        int4 extent = handle->sleigh->oneInstruction(pcode, address);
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
            for (auto &model : arch->protoModels) model.second->setCoreBeforeFloat(true);
        }
        std::unique_ptr<rampage::TokenEmitter> emitter(new rampage::TokenEmitter(handle->tokens));
        arch->print->setEmitter(emitter.get());
        handle->emitter = emitter.release();
        handle->nextExternal = arch->getDefaultCodeSpace()->getHighest();
        Handle *owner = handle.get();
        arch->derivedPrototype = [owner](uintb entry) { return owner->derivedPieces.count(entry) != 0; };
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
            function->setDisplayName(name);
        }
    });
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
            uintb size = handle->arch->min_funcsymbol_size;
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
            target = candidate;
            handle->nextExternal = candidate - 1;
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

const char *rampage_decomp_prototype(void *h, uint64_t addr, uint8_t indirect, const char *text) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        Address entry(handle->arch->getDefaultCodeSpace(), addr);
        Scope *global = handle->arch->symboltab->getGlobalScope();
        nativeMutation = indirect != 0;
        Funcdata *function = indirect != 0 ? global->queryExternalRefFunction(entry) : global->queryFunction(entry);
        if (function == nullptr) throw LowlevelError("Prototype target is not registered");
        PrototypePieces pieces;
        std::istringstream input(text);
        nativeMutation = true;
        parse_protopieces(pieces, input, handle->arch);
        handle->arch->clearAnalysis(function);
        function->getFuncProto().setPieces(pieces);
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

// Names the global at a data address that has no typed symbol, without locking its type or size.
const char *rampage_decomp_data_name(void *h, uint64_t addr, const char *name) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &nativeMutation) {
        if (!identifier(name)) throw LowlevelError("Data name must be a C identifier");
        if (addr > handle->arch->getDefaultDataSpace()->getHighest())
            throw LowlevelError("Data name address exceeds the data space");
        NamedGlobalScope &scope = namedGlobals(handle);
        nativeMutation = true;
        scope.addLabel(addr, name);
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
        if (!constantName.empty()) handle->arch->translate->getRegister(constantName);
        handle->entryAddressRegister = addressName;
        handle->entryConstantRegister = constantName;
        handle->entryConstant = value;
    });
}

// Records the entry register values for the function at `entry`, before its flow is followed.
void trackEntryRegisters(Handle *handle, const Address &entry) {
    if (handle->entryAddressRegister.empty() && handle->entryConstantRegister.empty()) return;
    Architecture *arch = handle->arch;
    Address end = entry + 1;
    TrackedSet &set = arch->context->createSet(entry, end);
    if (!handle->entryAddressRegister.empty()) {
        TrackedContext tracked;
        tracked.loc = arch->translate->getRegister(handle->entryAddressRegister);
        tracked.val = entry.getOffset();
        set.push_back(tracked);
    }
    if (!handle->entryConstantRegister.empty()) {
        TrackedContext tracked;
        tracked.loc = arch->translate->getRegister(handle->entryConstantRegister);
        tracked.val = handle->entryConstant;
        set.push_back(tracked);
    }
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

// Whether an input or argument in a float-class argument register that nothing else types is a float: only for a
// hard-float ABI the caller established (ParamListStandard::isFloatRegisterInput).
const char *rampage_decomp_float_registers(void *h, uint8_t enabled) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    return mutate(handle, [&](bool &) {
        for (auto &model : handle->arch->protoModels) model.second->setFloatRegisterTyping(enabled != 0);
    });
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
        std::istringstream input(declaration);
        nativeMutation = true;
        Datatype *type = parse_type(input, name, handle->arch);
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
        std::istringstream in(text);
        nativeMutation = true;
        parse_C(handle->arch, in);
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
            fd->setInferenceHint(rampage::nativeInferenceHint, &context);
            bool identityPreserved = InferenceHintIdentityProbe::check(*fd, input, hint);
            fd->setInferenceHint(nullptr, nullptr);
            if (!identityPreserved)
                throw LowlevelError("Unmapped register reuse acquired an unrelated parameter hint");
        } catch (...) {
            fd->setInferenceHint(nullptr, nullptr);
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
        std::set<Datatype *> seen;
        rampage::type_library::assertCompleteGraph(type, seen);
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
    Architecture *arch = handle->arch;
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
    try {
        Address entry(arch->getDefaultCodeSpace(), addr);
        if (const char *variable = alternateIsaVariable(arch)) {
            nativeMutation = true;
            arch->context->setVariable(variable, entry, thumb != 0 ? 1 : 0);
        }
        nativeMutation = true;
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
        fd->setInferenceHint(rampage::nativeInferenceHint, &hintContext);
        fd->setCallInferenceHint(rampage::nativeCallInferenceHint, &hintContext);
        trackEntryRegisters(handle, entry);
        arch->clearAnalysis(fd);
        // The entry is not a lower flow bound: cold blocks and tail targets can precede it.
        Address low(arch->getDefaultCodeSpace(), 0);
        Address high(arch->getDefaultCodeSpace(), arch->getDefaultCodeSpace()->getHighest());
        for (uintb site : handle->tailCalls)
            fd->getOverride().insertFlowOverride(Address(arch->getDefaultCodeSpace(), site), Override::CALL_RETURN);
        fd->followFlow(low, high);
        if (handle->inferCalleeEffects) inferCalleeEffects(handle, fd);
        CalleeView view;
        bool viewed = handle->deriveCalleePrototypes && handle->vtables.empty();
        if (handle->deriveCalleePrototypes) {
            view = deriveCalleePrototypes(handle, fd);
            if (viewed) applyView(handle, fd, view);
            fd->followFlow(low, high);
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
                fd->followFlow(low, high);
            }
            hintContext.callees = &handle->calleeTypeShapes;
        }
        freshAnalysis(handle, fd);
        if (keepsInference(handle)) handle->analysed.insert(addr);
        OwnEffectsLifted ownEffects(handle, fd);
        arch->allacts.getCurrent()->reset(*fd);
        arch->allacts.getCurrent()->perform(*fd);
        if (!handle->preparingTypeHintContext && !handle->vtables.empty())
            resolveVirtualCalls(handle, fd, low, high, hintContext);
        auto local = handle->localOverrides.find(addr);
        if (local != handle->localOverrides.end()) {
            rampage::applyLocals(fd, local->second, savedLocals);
            arch->clearAnalysis(fd);
            hintContext.edges = 0;
            fd->followFlow(low, high);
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
                fd->followFlow(low, high);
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
        fd->setInferenceHint(nullptr, nullptr);
        fd->setCallInferenceHint(nullptr, nullptr);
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
        handle->results = rampage::collectResults(fd, handle->externalSlots, &savedLocals);
        nativeMutation = false;
        for (auto &token : handle->tokens) {
            if (!token.hasAddress || (token.kind != "call" && token.kind != "function")) continue;
            auto external = handle->externalSlots.find(token.address);
            if (external != handle->externalSlots.end()) token.address = external->second;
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
        if (fd != nullptr) fd->setInferenceHint(nullptr, nullptr);
        if (fd != nullptr) fd->setCallInferenceHint(nullptr, nullptr);
        try {
            if (fd != nullptr) rampage::restoreLocals(fd->getScopeLocal(), savedLocals);
        } catch (...) {
            handle->unsafeCleanup = true;
        }
        failDecompilation(handle, fd, err.explain.c_str(), true);
        return nullptr;
    } catch (const DecoderError &error) {
        if (fd != nullptr) fd->setInferenceHint(nullptr, nullptr);
        if (fd != nullptr) fd->setCallInferenceHint(nullptr, nullptr);
        handle->unsafeCleanup |= nativeMutation;
        failDecompilation(handle, fd, error.explain.c_str(), false);
        return nullptr;
    } catch (const std::exception &error) {
        if (fd != nullptr) fd->setInferenceHint(nullptr, nullptr);
        if (fd != nullptr) fd->setCallInferenceHint(nullptr, nullptr);
        handle->unsafeCleanup |= nativeMutation;
        failDecompilation(handle, fd, error.what(), false);
        return nullptr;
    } catch (...) {
        if (fd != nullptr) fd->setInferenceHint(nullptr, nullptr);
        if (fd != nullptr) fd->setCallInferenceHint(nullptr, nullptr);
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
    ~DeadlineScope() { ghidra::rampage_action_deadline = previous; }
    DeadlineScope(const DeadlineScope &) = delete;
    DeadlineScope &operator=(const DeadlineScope &) = delete;
};
}

char *rampage_decomp_function(void *h, uint64_t addr, const char *name, uint8_t thumb) noexcept {
    Handle *handle = static_cast<Handle *>(h);
    DeadlineScope deadline(handle->timeLimitMs);
    char *text = decompileFunction(h, addr, name, thumb);
    if (text != nullptr || !handle->parameterEvidence || handle->preparingTypeHintContext || handle->arch == nullptr
        || handle->poisoned || handle->unsafeCleanup)
        return text;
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
