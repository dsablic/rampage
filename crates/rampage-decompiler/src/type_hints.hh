#pragma once

#include "extensions.hh"
#include "local_variables.hh"
#include "results.hh"
#include <algorithm>
#include <set>

namespace rampage {

struct NativeTypeHint {
    uint32_t kind;
    uint32_t index;
    NativeLocalOverride storage;
};

struct TypeHint {
    uint32_t kind;
    uint32_t index;
    LocalOverride storage;
};

inline std::vector<TypeHint> prepareTypeHints(ghidra::Architecture *arch,
                                             const NativeTypeHint *records, size_t count) {
    using namespace ghidra;
    if (count > 256) throw LowlevelError("Native type hint count exceeds 256");
    std::vector<TypeHint> hints;
    for (size_t i = 0; i < count; ++i) {
        const auto &record = records[i];
        if (record.kind > 2 || record.index >= 256 || record.storage.dataType == nullptr)
            throw LowlevelError("Invalid native type hint target");
        if (record.kind == 0) {
            auto locals = prepareLocals(arch, &record.storage, 1);
            auto meta = locals[0].type->getMetatype();
            if (meta == TYPE_STRUCT || meta == TYPE_UNION || meta == TYPE_ARRAY)
                throw LowlevelError("Unsupported aggregate native local hint");
            hints.push_back({record.kind, record.index, std::move(locals[0])});
            continue;
        }
        std::string declaration(record.storage.dataType);
        if (declaration.empty() || declaration.size() > 4096
            || declaration.find_first_of(";{}=()[]") != std::string::npos)
            throw LowlevelError("Type hint requires a bounded scalar or pointer abstract declaration");
        std::string name;
        Datatype *type = declaredType(arch, localTypeDeclaration(arch, declaration) + " __rampage_type_hint", name);
        if (name != "__rampage_type_hint" || type->getSize() <= 0
            || type->getSize() > 1048576 || type->getMetatype() == TYPE_CODE
            || type->getMetatype() == TYPE_VOID || type->getMetatype() == TYPE_STRUCT
            || type->getMetatype() == TYPE_UNION || type->getMetatype() == TYPE_ARRAY)
            throw LowlevelError("Unsupported native type hint declaration");
        hints.push_back({record.kind, record.index, {Address(), type->getSize(), {}, "", type}});
    }
    return hints;
}

struct ResolvedTypeHint {
    LocalOverride storage;
    bool result;
    bool input;
};

struct CalleeTypeShape {
    std::string model;
    std::vector<ghidra::ParameterPieces> parameters;
    std::vector<bool> parameterHints;
    ghidra::ParameterPieces output;
    bool hasOutput;
    bool outputHinted;
};

// A class recover_classes grouped parameters into: its shared structure's name, size and fields (offset, size).
// One field of a recovered class: plain bytes, a pointer (to `target`'s class when named), or the vtable pointer.
struct ClassField {
    enum Kind : ghidra::int4 { plain = 0, pointer = 1, vtable = 2, floating = 3 };
    ghidra::int4 offset = 0;
    ghidra::int4 size = 0;
    Kind kind = plain;
    std::string target;
};

struct ClassLayout {
    std::string name;
    ghidra::int4 size = 0;
    std::vector<ClassField> fields;
};

// Each grouped parameter, by its function's entry and its storage (space name, offset, size).
using ClassParameters = std::map<std::tuple<ghidra::uintb, std::string, ghidra::uintb, ghidra::int4>, ClassLayout>;

struct TypeHintContext {
    std::vector<ResolvedTypeHint> own;
    const std::map<ghidra::uintb, CalleeTypeShape> *callees;
    size_t edges = 0;
    const std::vector<SavedLocal> *locals = nullptr;
    // Type unlocked recovered parameters from their own use (derivedParameterType); never a lock.
    bool deriveParameters = false;
    // Parameters recover_classes grouped into a class: typed with its shared structure (classParameterType).
    const ClassParameters *classes = nullptr;
};

inline bool scalarRegisterOutput(const ghidra::FuncProto &prototype) {
    using namespace ghidra;
    if (!prototype.hasModel()) return false;
    const auto *output = prototype.getOutput();
    auto meta = output->getType()->getMetatype();
    const auto &address = output->getAddress();
    return !output->isIndirectStorage() && !output->isHiddenReturn() && !address.isInvalid()
        && address.getSpace()->getType() == IPTR_PROCESSOR && output->getSize() > 0
        && (meta == TYPE_PTR || meta == TYPE_INT || meta == TYPE_UINT || meta == TYPE_BOOL || meta == TYPE_FLOAT)
        && !prototype.getArch()->translate->getRegisterName(address.getSpace(), address.getOffset(),
            output->getSize()).empty();
}

inline bool boundedRawReturnSuffix(ghidra::Funcdata *function, const ghidra::FuncCallSpecs *call) {
    using namespace ghidra;
    const auto &prototype = function->getFuncProto();
    if (!prototype.isOutputLocked() || prototype.numParams() > 256 || !scalarRegisterOutput(prototype)) return false;
    for (int4 i = 0; i < prototype.numParams(); ++i)
        if (prototype.getParam(i)->isHiddenReturn() || prototype.getParam(i)->isIndirectStorage()) return false;
    const auto *op = call->getOp();
    const auto *block = op == nullptr ? nullptr : op->getParent();
    if (block == nullptr || block->sizeOut() != 0) return false;
    const PcodeOp *normalReturn = nullptr;
    size_t returns = 0;
    for (auto iter = function->beginOp(CPUI_RETURN); iter != function->endOp(CPUI_RETURN); ++iter) {
        if (++returns > 256) return false;
        if ((*iter)->isDead() || (*iter)->getHaltType() != 0) continue;
        if (normalReturn != nullptr) return false;
        normalReturn = *iter;
    }
    if (normalReturn == nullptr || normalReturn->getParent() != block) return false;
    using Location = std::pair<Address, int4>;
    const auto *output = prototype.getOutput();
    std::vector<Location> values{{output->getAddress(), output->getSize()}};
    bool after = false;
    size_t visited = 0;
    for (auto iter = block->beginOp(); iter != block->endOp(); ++iter) {
        const auto *next = *iter;
        if (next == op) { after = true; continue; }
        if (!after || next->isDead()) continue;
        if (++visited > 256) return false;
        if (next == normalReturn)
            return std::find(values.begin(), values.end(), Location(output->getAddress(), output->getSize()))
                != values.end();
        auto code = next->code();
        if (code == CPUI_CALL || code == CPUI_CALLIND || code == CPUI_CALLOTHER || code == CPUI_BRANCH
            || code == CPUI_CBRANCH || code == CPUI_BRANCHIND || code == CPUI_RETURN) return false;
        const auto *written = next->getOut();
        if (written == nullptr) continue;
        bool copied = (code == CPUI_COPY || code == CPUI_CAST) && next->numInput() == 1
            && next->getIn(0)->getSize() == written->getSize()
            && std::find(values.begin(), values.end(), Location(next->getIn(0)->getAddr(), written->getSize()))
                != values.end();
        for (auto value = values.begin(); value != values.end();) {
            const auto &address = written->getAddr();
            bool overlap = address.getSpace() == value->first.getSpace()
                && (address.getOffset() >= value->first.getOffset()
                    ? address.getOffset() - value->first.getOffset() < uintb(value->second)
                    : value->first.getOffset() - address.getOffset() < uintb(written->getSize()));
            if (overlap) value = values.erase(value);
            else ++value;
        }
        if (copied) values.push_back({written->getAddr(), written->getSize()});
    }
    return false;
}

inline CalleeTypeShape collectCalleeTypeShape(ghidra::Funcdata *function, const std::vector<TypeHint> &hints,
                                             const std::vector<SavedLocal> &saved) {
    using namespace ghidra;
    const auto &prototype = function->getFuncProto();
    if (!prototype.hasModel() || prototype.isDotdotdot() || prototype.hasInputErrors()
        || prototype.hasOutputErrors() || prototype.numParams() > 256)
        throw LowlevelError("Unsupported native callee hint shape");
    CalleeTypeShape shape{};
    shape.model = prototype.getModelName();
    for (int4 i = 0; i < prototype.numParams(); ++i) {
        const auto *parameter = prototype.getParam(i);
        const auto *symbol = function->getScopeLocal()->getCategorySymbol(Symbol::function_parameter, i);
        const auto *entry = symbol == nullptr ? nullptr : symbol->getFirstWholeMap();
        auto meta = parameter->getType()->getMetatype();
        if (!results_detail::wholeMapping(symbol, entry) || parameter->isHiddenReturn()
            || parameter->isIndirectStorage() || parameter->getAddress().isInvalid()
            || parameter->getAddress().getSpace()->getType() != IPTR_PROCESSOR
            || entry->getAddr() != parameter->getAddress() || entry->getSize() != parameter->getSize()
            || meta == TYPE_STRUCT || meta == TYPE_UNION || meta == TYPE_ARRAY
            || function->getArch()->translate->getRegisterName(parameter->getAddress().getSpace(),
                parameter->getAddress().getOffset(), parameter->getSize()).empty())
            throw LowlevelError("Unsupported native callee hint: parameter needs one complete register mapping");
        ParameterPieces piece;
        piece.addr = parameter->getAddress();
        piece.type = parameter->getType();
        piece.flags = 0;
        shape.parameters.push_back(piece);
        bool hinted = analystTypeLocked(symbol, &saved);
        for (const auto &hint : hints)
            hinted |= (hint.kind == 1 && hint.index == uint32_t(i))
                || (hint.kind == 0 && matchesLocal(entry, hint.storage));
        shape.parameterHints.push_back(hinted);
    }
    const auto *output = prototype.getOutput();
    auto meta = output->getType()->getMetatype();
    shape.hasOutput = meta != TYPE_VOID;
    shape.outputHinted = output->isTypeLocked();
    for (const auto &hint : hints) shape.outputHinted |= hint.kind == 2;
    if (shape.hasOutput) {
        if (output->isIndirectStorage() || output->isHiddenReturn() || output->getAddress().isInvalid()
            || output->getAddress().getSpace()->getType() != IPTR_PROCESSOR
            || meta == TYPE_STRUCT || meta == TYPE_UNION || meta == TYPE_ARRAY
            || function->getArch()->translate->getRegisterName(output->getAddress().getSpace(),
                output->getAddress().getOffset(), output->getSize()).empty())
            throw LowlevelError("Unsupported native callee hint return storage");
        shape.output.addr = output->getAddress();
        shape.output.type = output->getType();
        shape.output.flags = 0;
    }
    // Check native ABI classification without applying a prototype or allocating replacement storage.
    PrototypePieces probe{};
    prototype.getPieces(probe);
    std::vector<ParameterPieces> classified;
    try {
        probe.model->assignParameterStorage(probe, classified, false);
    } catch (const LowlevelError &) {
        throw LowlevelError("Unsupported native callee hint ABI classification");
    }
    if (classified.size() != shape.parameters.size() + 1)
        throw LowlevelError("Unsupported native callee hint: ABI classification introduces hidden storage");
    for (size_t i = 0; i < classified.size(); ++i) {
        const auto &piece = classified[i];
        if ((piece.flags & (ParameterPieces::hiddenretparm | ParameterPieces::indirectstorage)) != 0)
            throw LowlevelError("Unsupported native callee hint hidden or indirect ABI classification");
        if (i == 0 && !shape.hasOutput) continue;
        const auto &actual = i == 0 ? shape.output : shape.parameters[i - 1];
        if (piece.addr != actual.addr || piece.type->getSize() != actual.type->getSize())
            throw LowlevelError("Unsupported native callee hint: hinted type changes the recovered ABI storage class");
    }
    return shape;
}

inline const CalleeTypeShape *calleeShape(const TypeHintContext &context, const ghidra::FuncCallSpecs *call) {
    if (context.callees == nullptr || call->getEntryAddress().isInvalid() || call->getOp() == nullptr
        || call->getOp()->code() != ghidra::CPUI_CALL || call->isDotdotdot()) return nullptr;
    auto found = context.callees->find(call->getEntryAddress().getOffset());
    return found == context.callees->end() ? nullptr : &found->second;
}

inline bool nativeCallInferenceHint(ghidra::Funcdata &function, ghidra::FuncCallSpecs *call,
                                    bool output, void *opaque) {
    using namespace ghidra;
    auto &context = *static_cast<TypeHintContext *>(opaque);
    const auto *shape = calleeShape(context, call);
    if (shape == nullptr) return false;
    if (!call->hasModel() || call->getModelName() != shape->model)
        throw LowlevelError("Unsupported native callee hint: calling-convention mismatch");
    if (output) {
        if (!shape->hasOutput || call->isOutputLocked()) return false;
        call->setOutput(shape->output);
        function.newVarnodeOut(shape->output.type->getSize(), shape->output.addr, call->getOp());
        return true;
    }
    if (call->isInputLocked()) return false;
    if (++context.edges > 256) throw LowlevelError("Native callee hint call edges exceed 256");
    auto *active = call->getActiveInput();
    if (active->getNumTrials() != 0 || call->getOp()->numInput() != 1)
        throw LowlevelError("Unsupported native callee hint: existing call input trials");
    call->clearUnlockedInput();
    for (size_t i = 0; i < shape->parameters.size(); ++i) {
        const auto &piece = shape->parameters[i];
        call->setParam(i, "", piece);
        active->registerTrial(piece.addr, piece.type->getSize());
        active->getTrial(i).markActive();
        function.opInsertInput(call->getOp(), function.newVarnode(piece.type->getSize(), piece.addr),
            call->getOp()->numInput());
    }
    return true;
}

inline bool analystCallValue(const ghidra::Varnode *value, const std::vector<SavedLocal> *saved) {
    if (value == nullptr) return false;
    const auto *source = results_detail::copySource(value);
    if (source == nullptr || source->isConstant()) return value->isTypeLock();
    const auto *high = source->getHigh();
    const auto *symbol = high == nullptr ? nullptr : high->getSymbol();
    return symbol == nullptr ? value->isTypeLock() : analystTypeLocked(symbol, saved);
}

inline void verifyCalleeTypeHints(ghidra::Funcdata *function, const TypeHintContext &context) {
    using namespace ghidra;
    for (int4 i = 0; i < function->numCalls(); ++i) {
        const auto *call = function->getCallSpecs(i);
        const auto *shape = calleeShape(context, call);
        if (shape == nullptr) continue;
        // A context looked at for its result alone, which nobody gave hints for, promised nothing.
        const auto &hinted = shape->parameterHints;
        if (!shape->outputHinted && std::find(hinted.begin(), hinted.end(), true) == hinted.end()) continue;
        const auto *op = call->getOp();
        if (!call->isInputLocked()) {
            if (op->numInput() - 1 != int4(shape->parameters.size()))
                throw LowlevelError("Unsupported native callee hint: unlocked call shape was not retained");
            for (size_t slot = 0; slot < shape->parameters.size(); ++slot) {
                const auto *value = op->getIn(slot + 1);
                if (!shape->parameterHints[slot] || analystCallValue(value, context.locals)
                    || value->isConstant()) continue;
                if (value->getHigh()->getType() != shape->parameters[slot].type)
                    throw LowlevelError("Unsupported native callee hint: unlocked argument type was not retained");
            }
        }
        if (!call->isOutputLocked() && shape->hasOutput && shape->outputHinted) {
            const auto *value = op->getOut();
            if (!analystCallValue(value, context.locals)
                && (value == nullptr || value->getHigh()->getType() != shape->output.type))
                throw LowlevelError("Unsupported native callee hint: unlocked result type was not retained");
        }
    }
}

inline ghidra::Symbol *hintSymbol(ghidra::Funcdata *function, const LocalOverride &key) {
    using namespace ghidra;
    Symbol *found = nullptr;
    const auto *scope = function->getScopeLocal();
    for (auto iter = scope->begin(); iter != scope->end(); ++iter) {
        const auto *entry = *iter;
        Symbol *symbol = entry->getSymbol();
        if (!matchesLocal(entry, key) || !results_detail::isVariable(symbol)) continue;
        if (!results_detail::wholeMapping(symbol, entry) || found != nullptr)
            throw LowlevelError("Unsupported ambiguous or split native hint symbol");
        found = symbol;
    }
    if (found == nullptr) throw LowlevelError("Unsupported native hint: whole symbol mapping did not survive");
    return found;
}

inline std::vector<ResolvedTypeHint> resolveTypeHints(ghidra::Funcdata *function,
                                                     const std::vector<TypeHint> &hints,
                                                     const std::vector<SavedLocal> &saved) {
    using namespace ghidra;
    const auto &prototype = function->getFuncProto();
    if (prototype.isDotdotdot() || prototype.hasInputErrors() || prototype.hasOutputErrors())
        throw LowlevelError("Unsupported variadic or malformed native hint prototype");
    for (int4 i = 0; i < prototype.numParams(); ++i) {
        const auto *parameter = prototype.getParam(i);
        auto meta = parameter->getType()->getMetatype();
        if (parameter->isHiddenReturn() || parameter->isIndirectStorage() || parameter->getAddress().isInvalid()
            || parameter->getAddress().isJoin()
            || meta == TYPE_STRUCT || meta == TYPE_UNION || meta == TYPE_ARRAY)
            throw LowlevelError("Unsupported aggregate, hidden or indirect native hint parameter");
    }
    std::vector<ResolvedTypeHint> result;
    for (const auto &hint : hints) {
        LocalOverride key = hint.storage;
        if (hint.kind == 2) {
            const auto *output = prototype.getOutput();
            if (output->isTypeLocked()) continue;
            auto meta = output->getType()->getMetatype();
            if (output->isIndirectStorage() || output->getAddress().isInvalid() || output->getAddress().isJoin()
                || meta == TYPE_STRUCT || meta == TYPE_UNION || meta == TYPE_ARRAY
                || output->getSize() != key.type->getSize())
                throw LowlevelError("Unsupported native return hint width or storage");
            result.push_back({key, true, false});
            continue;
        }
        if (hint.kind == 1) {
            if (hint.index >= uint32_t(prototype.numParams()))
                throw LowlevelError("Native parameter hint index was not recovered");
            const auto *symbol = function->getScopeLocal()->getCategorySymbol(Symbol::function_parameter, hint.index);
            if (analystTypeLocked(symbol, &saved)) continue;
            const auto *entry = symbol == nullptr ? nullptr : symbol->getFirstWholeMap();
            if (!results_detail::wholeMapping(symbol, entry))
                throw LowlevelError("Unsupported native parameter hint mapping");
            key.address = entry->getAddr();
            key.size = entry->getSize();
            for (auto range = entry->getUseLimit().begin(); range != entry->getUseLimit().end(); ++range)
                key.ranges.push_back({range->getSpace(), range->getFirst(), range->getLast()});
        }
        Symbol *symbol = hintSymbol(function, key);
        if (analystTypeLocked(symbol, &saved)) continue;
        if (key.size != key.type->getSize())
            throw LowlevelError("Native type hint width differs from recovered whole symbol mapping");
        for (const auto &prior : result)
            if (!prior.result && prior.storage.address == key.address && prior.storage.size == key.size
                && matchesLocal(symbol->getMapEntry(0), prior.storage))
                throw LowlevelError("Duplicate native hint owning symbol");
        result.push_back({std::move(key), false, symbol->getCategory() == Symbol::function_parameter});
    }
    return result;
}

// What one function does with an incoming parameter value: loads and stores through it (with the constant
// offset from the value, when every step from the input is a constant add) and calls through it.
struct ParameterUse {
    std::map<ghidra::int4, ghidra::int4> widths;  // offset -> access width; 0 marks two widths at one offset
    bool dereferenced = false;
    bool indexed = false;
    bool called = false;
};

inline ParameterUse parameterUse(const ghidra::Varnode *input) {
    using namespace ghidra;
    ParameterUse use;
    // `based`: the value is known to be the base of every add on the way, not possibly the index of one.
    struct Reach { const Varnode *value; int8 offset; bool exact; size_t depth; bool based; };
    std::vector<Reach> work{{input, 0, true, 0, true}};
    std::set<std::pair<const Varnode *, int8>> seen{{input, 0}};
    std::map<const Varnode *, int8> joins;
    // Keys for inexact values in `seen` and `joins`: no exact offset can take these.
    constexpr int8 inexact = INT64_MIN, inexactBased = INT64_MIN + 1;
    auto push = [&](const Varnode *value, int8 offset, bool exact, size_t depth, bool based) {
        if (value == nullptr || depth > 16 || seen.size() >= 256) return;
        if (offset <= -(int8(1) << 24) || offset >= (int8(1) << 24)) exact = false;
        if (!exact) offset = based ? inexactBased : inexact;
        if (seen.insert({value, offset}).second) work.push_back({value, offset, exact, depth, based});
    };
    auto record = [&](const Reach &at, int4 width) {
        // Through an add of two variables either may be the base (`dst + dstSize`), so such an access only says
        // the value takes part in indexing; it is no evidence that the value itself is a pointer.
        if (!at.exact) use.indexed = true;
        if (!at.based) return;
        use.dereferenced = true;
        if (!at.exact) return;
        if (at.offset < 0 || at.offset >= 4096) return;
        auto [found, added] = use.widths.emplace(int4(at.offset), width);
        if (!added && found->second != width) found->second = 0;
    };
    while (!work.empty()) {
        Reach at = work.back();
        work.pop_back();
        for (auto iter = at.value->beginDescend(); iter != at.value->endDescend(); ++iter) {
            const PcodeOp *op = *iter;
            const Varnode *out = op->getOut();
            size_t next = at.depth + 1;
            switch (op->code()) {
            case CPUI_COPY: case CPUI_CAST:
                push(out, at.offset, at.exact, next, at.based);
                break;
            case CPUI_MULTIEQUAL: {
                // The value reaching one join at two offsets is a pointer walked through a loop (`p += 16`): indexed.
                auto [join, added] = joins.emplace(out, at.exact ? at.offset : inexact);
                if (!added && join->second != (at.exact ? at.offset : inexact)) {
                    use.indexed = true;
                    break;
                }
                push(out, at.offset, at.exact, next, at.based);
                break;
            }
            case CPUI_INDIRECT:
                if (op->getIn(0) == at.value) push(out, at.offset, at.exact, next, at.based);
                break;
            case CPUI_INT_ADD: case CPUI_PTRSUB: case CPUI_INT_SUB: case CPUI_PTRADD: {
                if (op->code() != CPUI_INT_ADD && op->getIn(0) != at.value) break;
                const Varnode *other = op->getIn(op->getIn(0) == at.value ? 1 : 0);
                if (other == at.value) break;
                if (!other->isConstant() || (op->code() == CPUI_PTRADD && !op->getIn(2)->isConstant())) {
                    // PTRADD and PTRSUB name their base; INT_ADD of two variables does not.
                    push(out, 0, false, next, at.based && op->code() != CPUI_INT_ADD);
                    break;
                }
                // Offsets that matter are under 4 KiB; a larger constant (or any step of an inexact value) keeps
                // nothing exact, which also keeps the arithmetic below far from overflow.
                int8 constant = sign_extend(other->getOffset(), other->getSize() * 8 - 1);
                int8 scale = op->code() == CPUI_PTRADD ? int8(op->getIn(2)->getOffset()) : 1;
                const int8 bound = int8(1) << 20;
                if (!at.exact || constant <= -bound || constant >= bound || scale <= 0 || scale >= bound) {
                    push(out, 0, false, next, at.based);
                    break;
                }
                constant *= op->code() == CPUI_INT_SUB ? -scale : scale;
                push(out, at.offset + constant, true, next, at.based);
                break;
            }
            case CPUI_LOAD:
                if (op->getIn(1) == at.value && out != nullptr) record(at, out->getSize());
                break;
            case CPUI_STORE:
                if (op->getIn(1) == at.value) record(at, op->getIn(2)->getSize());
                break;
            case CPUI_CALLIND:
                if (op->getIn(0) == at.value && at.exact && at.offset == 0) use.called = true;
                break;
            default:
                break;
            }
        }
    }
    return use;
}

// A recovered parameter that is dereferenced is a pointer; one read or written at a constant offset beyond the first
// byte, and never indexed, points to a structure synthesized from the accesses (astruct_<entry>_<storage>).
// Returns null without such evidence, for a value no parameter can hold, or on a width the data space can't address.
inline ghidra::Datatype *derivedParameterType(const ghidra::Funcdata &function, const ghidra::Varnode *value) {
    using namespace ghidra;
    if (!value->isInput() || value->isConstant() || value->isAnnotation()
        || function.findVarnodeInput(value->getSize(), value->getAddr()) != value
        || !function.getFuncProto().possibleInputParam(value->getAddr(), value->getSize()))
        return nullptr;
    Architecture *arch = function.getArch();
    AddrSpace *data = arch->getDefaultDataSpace();
    if (value->getSize() != int4(data->getAddrSize())) return nullptr;
    ParameterUse use = parameterUse(value);
    TypeFactory *types = arch->types;
    auto pointerTo = [&](Datatype *pointee) { return types->getTypePointer(value->getSize(), pointee, data->getWordSize()); };
    if (use.called && !use.dereferenced) return pointerTo(types->getTypeCode());
    if (!use.dereferenced) return nullptr;
    // A pointer to a structure: read or written at a constant offset beyond the first byte, and never indexed by a
    // variable (a buffer read at a few fixed offsets too, `src[0]` and `src + n`, or walked through a loop, `p += 16`,
    // is a plain pointer). Bytes alone at several offsets are a byte array (`s[0]`, `s[1]`).
    bool beyond = std::any_of(use.widths.begin(), use.widths.end(), [](const auto &entry) {
        return entry.first > 0;
    });
    bool bytes = use.widths.size() >= 2 && std::all_of(use.widths.begin(), use.widths.end(), [](const auto &entry) {
        return entry.second == 1;
    });
    bool plain = use.indexed || !beyond || bytes;
    if (plain) {
        // Only a scalar width: a 16-byte vector copy (`movups`) says nothing about what the bytes are, and as a
        // pointee it reads as an array (`xunknown1 (*)[16]`).
        int4 single = use.widths.size() == 1 && !use.indexed ? use.widths.begin()->second : 0;
        int4 width = single == 2 || single == 4 || single == 8 ? single : 1;
        return pointerTo(types->getBase(width, TYPE_UNKNOWN));
    }
    std::vector<TypeField> fields;
    int4 end = 0;
    for (const auto &[offset, width] : use.widths) {
        if (offset < end) continue;  // overlaps the field before it: keep the first
        int4 size = width == 0 ? 1 : width;
        std::ostringstream name;
        name << "field_0x" << std::hex << offset;
        fields.emplace_back(int4(fields.size()), offset, name.str(), types->getBase(size, TYPE_UNKNOWN));
        end = offset + size;
    }
    // A wide access at offset 0 that covers every other one (`[p]` as 8 bytes, `[p+4]` as 4) is no structure.
    if (fields.size() == 1 && fields[0].offset == 0) return pointerTo(fields[0].type);
    std::ostringstream stem;
    stem << "astruct_" << std::hex << function.getAddress().getOffset() << '_';
    const Address &storage = value->getAddr();
    std::string location = arch->translate->getRegisterName(storage.getSpace(), storage.getOffset(), value->getSize());
    if (location.empty()) stem << storage.getSpace()->getName() << std::hex << storage.getOffset();
    else stem << location;
    auto same = [&](const Datatype *type) {
        if (type->getMetatype() != TYPE_STRUCT || type->getSize() != end) return false;
        const auto *existing = static_cast<const TypeStruct *>(type);
        if (existing->numDepend() != int4(fields.size())) return false;
        auto field = existing->beginField();
        for (const auto &want : fields)
            if (field->offset != want.offset || field->type != want.type || (field++)->name != want.name)
                return false;
        return true;
    };
    for (int4 attempt = 0; attempt < 64; ++attempt) {
        std::string name = stem.str() + (attempt == 0 ? "" : "_" + std::to_string(attempt + 1));
        Datatype *existing = types->findByName(name);
        if (existing != nullptr) {
            if (same(existing)) return pointerTo(existing);
            continue;
        }
        TypeStruct *created = types->getTypeStruct(name);
        DeclaredTypes::of(arch)->defineAggregate(TYPE_STRUCT, name, fields, end, 1);
        return pointerTo(created);
    }
    return nullptr;
}

// The shared structure of class `layout`, its fields typed: a pointer field to the structure of the class it points
// to (built here too, at most 8 classes deep, deeper ones as `undefined1 *`; one under construction further up is
// pointed to as it stands), the vtable pointer to code pointers. A complete structure of the name must match. Null
// when a different type holds the name, an incomplete structure (a forward declaration) included: only structures
// this builds, within one call, are filled in.
inline ghidra::Datatype *classStructure(ghidra::TypeFactory *types, ghidra::AddrSpace *data,
                                        const ClassLayout &layout, const ClassParameters &classes,
                                        std::set<std::string> &building) {
    using namespace ghidra;
    if (layout.size <= 0 || building.size() >= 8 || !building.insert(layout.name).second) return nullptr;
    struct Leave {
        std::set<std::string> &set;
        const std::string &name;
        ~Leave() { set.erase(name); }
    } leave{building, layout.name};
    Datatype *existing = types->findByName(layout.name);
    if (existing != nullptr && (existing->getMetatype() != TYPE_STRUCT || existing->isIncomplete())) return nullptr;
    // A structure is created only when some field fits, so none is left incomplete behind.
    bool fits = std::any_of(layout.fields.begin(), layout.fields.end(), [&](const ClassField &field) {
        return field.size > 0 && field.offset >= 0 && field.offset + field.size <= layout.size;
    });
    if (!fits) return nullptr;
    auto *structure = existing != nullptr ? static_cast<TypeStruct *>(existing) : types->getTypeStruct(layout.name);
    int4 pointerSize = int4(data->getAddrSize());
    uint4 wordSize = data->getWordSize();
    auto target = [&](const std::string &name) -> Datatype * {
        if (name.empty()) return nullptr;
        if (name == layout.name) return structure;
        Datatype *found = types->findByName(name);
        // Under construction further up (a cycle), or complete: point to it as it is.
        if (found != nullptr && found->getMetatype() == TYPE_STRUCT
            && (!found->isIncomplete() || building.count(name) != 0))
            return found;
        if (found != nullptr && (found->getMetatype() != TYPE_STRUCT || found->isIncomplete())) return nullptr;
        for (const auto &[key, other] : classes)
            if (other.name == name) return classStructure(types, data, other, classes, building);
        return nullptr;
    };
    std::vector<TypeField> fields;
    int4 end = 0;
    for (const auto &field : layout.fields) {
        if (field.offset < end || field.size <= 0 || field.offset + field.size > layout.size) continue;
        std::ostringstream name;
        name << "field_0x" << std::hex << field.offset;
        Datatype *type = types->getBase(field.size, TYPE_UNKNOWN);
        if (field.size == pointerSize && field.kind == ClassField::vtable) {
            type = types->getTypePointer(pointerSize, types->getTypePointer(pointerSize, types->getTypeCode(), wordSize),
                                         wordSize);
        } else if (field.size == pointerSize && field.kind == ClassField::pointer) {
            Datatype *to = target(field.target);
            type = types->getTypePointer(pointerSize, to != nullptr ? to : types->getBase(1, TYPE_UNKNOWN), wordSize);
        } else if (field.kind == ClassField::floating && (field.size == 4 || field.size == 8)) {
            // A member reads or writes it as a float: a constant stored there prints as one (`1e-11`, not
            // `0x2e158899`).
            type = types->getBase(field.size, TYPE_FLOAT);
        }
        fields.emplace_back(int4(fields.size()), field.offset, name.str(), type);
        end = field.offset + field.size;
    }
    if (fields.empty()) return nullptr;
    if (!structure->isIncomplete()) {
        // Built earlier (this decompilation or another): the same name, fields and types, or not this class's.
        if (structure->getSize() != layout.size || structure->numDepend() != int4(fields.size())) return nullptr;
        auto field = structure->beginField();
        for (const auto &want : fields)
            if (field->offset != want.offset || field->type != want.type || (field++)->name != want.name) return nullptr;
        return structure;
    }
    static_cast<DeclaredTypes *>(types)->defineAggregate(TYPE_STRUCT, layout.name, fields, layout.size, 1);
    return structure;
}

// A recovered parameter that recover_classes grouped into a class points to the class's shared structure: the same
// name and fields in every function, so the structure is the same whichever function is decompiled first. Null for
// any other value, or when a different type already holds the name.
inline ghidra::Datatype *classParameterType(const ghidra::Funcdata &function, const ghidra::Varnode *value,
                                            const ClassParameters &classes) {
    using namespace ghidra;
    if (classes.empty() || !value->isInput() || value->isConstant() || value->isAnnotation()
        || function.findVarnodeInput(value->getSize(), value->getAddr()) != value)
        return nullptr;
    const Address &storage = value->getAddr();
    auto found = classes.find({function.getAddress().getOffset(), storage.getSpace()->getName(), storage.getOffset(),
                               value->getSize()});
    if (found == classes.end()) return nullptr;
    Architecture *arch = function.getArch();
    AddrSpace *data = arch->getDefaultDataSpace();
    if (value->getSize() != int4(data->getAddrSize())) return nullptr;
    std::set<std::string> building;
    Datatype *structure = classStructure(arch->types, data, found->second, classes, building);
    return structure == nullptr ? nullptr : arch->types->getTypePointer(value->getSize(), structure, data->getWordSize());
}

inline ghidra::Datatype *nativeInferenceHint(const ghidra::Funcdata &function,
                                            const ghidra::Varnode *value, void *context) {
    using namespace ghidra;
    const auto &state = *static_cast<const TypeHintContext *>(context);
    const auto &hints = state.own;
    for (const auto &hint : hints) {
        if (value->getSize() != hint.storage.type->getSize()) continue;
        if (hint.result) {
            size_t visited = 0;
            for (auto iter = function.beginOp(CPUI_RETURN); iter != function.endOp(CPUI_RETURN); ++iter) {
                if (++visited > 256) break;
                const auto *op = *iter;
                if (op->isDead() || op->getHaltType() != 0 || op->numInput() != 2) continue;
                const Varnode *node = op->getIn(1);
                for (size_t depth = 0; depth <= 16; ++depth) {
                    if (node == value) return hint.storage.type;
                    const auto *definition = node->getDef();
                    if (depth == 16 || definition == nullptr || definition->numInput() != 1
                        || (definition->code() != CPUI_COPY && definition->code() != CPUI_CAST)
                        || definition->getIn(0)->getSize() != value->getSize()) break;
                    node = definition->getIn(0);
                }
            }
            continue;
        }
        if (value->getAddr() != hint.storage.address || value->isConstant() || value->isAnnotation()) continue;
        if (hint.input && (!value->isInput()
            || function.findVarnodeInput(value->getSize(), value->getAddr()) != value)) continue;
        const auto *entry = value->getSymbolEntry();
        if (entry == nullptr) {
            // A recovered parameter maps uniquely to an incoming SSA value, never a later register reuse.
            if (!hint.input || !value->isInput()) continue;
        } else if (!results_detail::wholeMapping(entry->getSymbol(), entry)
            || !matchesLocal(entry, hint.storage)) continue;
        Address use = value->getUsePoint(function);
        bool matches = hint.storage.ranges.empty();
        for (const auto &range : hint.storage.ranges)
            if (use.getSpace() == range.space && use.getOffset() >= range.start && use.getOffset() <= range.end)
                matches = true;
        if (matches) return hint.storage.type;
    }
    if (state.classes != nullptr)
        if (Datatype *type = classParameterType(function, value, *state.classes)) return type;
    // Caller values receive source-known callee context through the same unlocked native inference lattice.
    if (state.callees != nullptr) {
        size_t visited = 0;
        for (int4 i = 0; i < function.numCalls(); ++i) {
            if (++visited > 256) break;
            const auto *call = function.getCallSpecs(i);
            const auto *shape = calleeShape(state, call);
            if (shape == nullptr) continue;
            const auto *op = call->getOp();
            if (!call->isOutputLocked() && shape->hasOutput && value == op->getOut()
                && value->getSize() == shape->output.type->getSize()) {
                const auto &caller = function.getFuncProto();
                if (!shape->outputHinted && caller.isOutputLocked() && scalarRegisterOutput(caller)
                    && caller.getOutput()->getAddress() == shape->output.addr
                    && caller.getOutput()->getSize() == value->getSize()
                    && results_detail::directReturn(&function, value))
                    return caller.getOutputType();
                return shape->output.type;
            }
            if (call->isInputLocked() || op->numInput() - 1 != int4(shape->parameters.size())) continue;
            for (int4 slot = 1; slot < op->numInput(); ++slot)
                if (op->getIn(slot) == value && value->getSize() == shape->parameters[slot - 1].type->getSize())
                    return shape->parameters[slot - 1].type;
        }
    }
    return state.deriveParameters ? derivedParameterType(function, value) : nullptr;
}

inline void verifyTypeHints(ghidra::Funcdata *function, const std::vector<ResolvedTypeHint> &hints,
                            const std::vector<SavedLocal> &saved) {
    for (const auto &hint : hints) {
        bool locked = hint.result ? function->getFuncProto().getOutput()->isTypeLocked()
            : analystTypeLocked(hintSymbol(function, hint.storage), &saved);
        const auto *type = hint.result ? function->getFuncProto().getOutputType()
            : hintSymbol(function, hint.storage)->getType();
        if (locked || type != hint.storage.type)
            throw ghidra::LowlevelError("Unsupported native soft hint: unlocked type was not retained by analysis");
    }
}

RAMPAGE_REACH(ClearSymbolLinks, &ghidra::Varnode::clearSymbolLinks, void (ghidra::Varnode::*)())
RAMPAGE_REACH(SetSymbolEntry, &ghidra::Varnode::setSymbolEntry, void (ghidra::Varnode::*)(ghidra::SymbolEntry *))

// Detaches and restores symbol links, for a regression test only.
class InferenceHintIdentityProbe {
public:
    static bool check(ghidra::Funcdata &function, ghidra::Varnode *input, ghidra::Datatype *hint) {
        using namespace ghidra;
        if (!function.isProcComplete() || input == nullptr || hint == nullptr
            || input->getSize() != hint->getSize()
            || function.findVarnodeInput(input->getSize(), input->getAddr()) != input) return false;
        SymbolEntry *original = input->getSymbolEntry();
        (input->*reach(ClearSymbolLinks()))();
        bool inputMatches;
        try {
            inputMatches = inferenceHint(function, input) == hint;
        } catch (...) {
            if (original != nullptr) (input->*reach(SetSymbolEntry()))(original);
            throw;
        }
        if (original != nullptr) (input->*reach(SetSymbolEntry()))(original);
        PcodeOp *definition = function.newOp(2, function.getAddress() + 1);
        function.opSetOpcode(definition, CPUI_INT_ADD);
        function.opSetInput(definition, input, 0);
        function.opSetInput(definition, function.newConstant(input->getSize(), 1), 1);
        Varnode *later = function.newVarnodeOut(input->getSize(), input->getAddr(), definition);
        (later->*reach(ClearSymbolLinks()))();
        Datatype *before = later->getType();
        return inputMatches && inferenceHint(function, later) == nullptr && later->getType() == before;
    }
};

} // namespace rampage
