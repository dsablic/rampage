// What rampage asks of a function's prototype, or changes in it, that Ghidra has no public function for.
#pragma once

#include "coreaction.hh"
#include "funcdata.hh"

#include <algorithm>
#include <vector>

namespace rampage {

// Private members of Ghidra's classes, by a tag: C++ lets an explicit instantiation name them. One that a later Ghidra
// renames does not compile.
template <typename Tag, typename Tag::Pointer Member> struct Reach {
    friend typename Tag::Pointer reach(Tag) { return Member; }
};
#define RAMPAGE_REACH(tag, member, ...)      \
    struct tag {                             \
        using Pointer = __VA_ARGS__;         \
        friend Pointer reach(tag);           \
    };                                       \
    template struct Reach<tag, &ghidra::member>;

RAMPAGE_REACH(PrototypeEffects, FuncProto::effectlist, std::vector<ghidra::EffectRecord> ghidra::FuncProto::*)
RAMPAGE_REACH(MergeEffects, FuncProto::decodeEffect, void (ghidra::FuncProto::*)())
RAMPAGE_REACH(PrototypeModel, FuncProto::model, ghidra::ProtoModel *ghidra::FuncProto::*)
RAMPAGE_REACH(ModelInputs, ProtoModel::input, ghidra::ParamList *ghidra::ProtoModel::*)
RAMPAGE_REACH(BuildLocalTypes, ActionInferTypes::buildLocaltypes, void (*)(ghidra::Funcdata &))
RAMPAGE_REACH(PropagateType, ActionInferTypes::propagateOneType, void (*)(ghidra::TypeFactory *, ghidra::Varnode *))
RAMPAGE_REACH(PropagateReturns, ActionInferTypes::propagateAcrossReturns, void (*)(ghidra::Funcdata &))
RAMPAGE_REACH(PropagateStack, ActionInferTypes::propagateSpacebaseRef,
              void (*)(ghidra::Funcdata &, ghidra::Varnode *))
RAMPAGE_REACH(WriteTypes, ActionInferTypes::writeBack, bool (*)(ghidra::Funcdata &))
#undef RAMPAGE_REACH

// Drops what overrideEffects set, so that the calling convention's effects apply again.
inline void clearEffectOverrides(ghidra::FuncProto &proto) { (proto.*reach(PrototypeEffects())).clear(); }

// Says what calls of the function do to some registers, whatever its calling convention has for them.
inline void overrideEffects(ghidra::FuncProto &proto, const std::vector<ghidra::EffectRecord> &records) {
    if (records.empty()) return;
    std::vector<ghidra::EffectRecord> &effects = proto.*reach(PrototypeEffects());
    effects.insert(effects.end(), records.begin(), records.end());
    (proto.*reach(MergeEffects()))();
}

// Whether the calling convention passes a float in exactly this storage: an `s` or `d` register, not part of one.
inline bool hasFloatRegister(const ghidra::FuncProto &proto, const ghidra::Address &loc, ghidra::int4 size) {
    using namespace ghidra;
    if (!proto.hasModel()) return false;
    const ProtoModel *model = proto.*reach(PrototypeModel());
    const auto *inputs = dynamic_cast<const ParamListStandard *>(model->*reach(ModelInputs()));
    if (inputs == nullptr) return false;
    for (const ParamEntry &entry : inputs->getEntry())
        if (entry.getMinSize() <= size && entry.justifiedContain(loc, size) == 0)
            return entry.getType() == TYPECLASS_FLOAT && entry.getSpace()->getType() != IPTR_SPACEBASE;
    return false;
}

// Puts the trials for core registers before those for float registers, and those on the stack after both.
inline void sortCoreBeforeFloat(ghidra::ParamActive &active) {
    using namespace ghidra;
    std::vector<ParamTrial> trials;
    for (int4 i = 0; i < active.getNumTrials(); ++i) trials.push_back(active.getTrial(i));
    const auto rank = [](const ParamTrial &trial) {
        const ParamEntry *entry = trial.getEntry();
        if (entry == nullptr) return 3;
        if (entry->getSpace()->getType() == IPTR_SPACEBASE) return 2;
        return entry->getType() == TYPECLASS_FLOAT ? 1 : 0;
    };
    std::stable_sort(trials.begin(), trials.end(), [&](const ParamTrial &left, const ParamTrial &right) {
        return rank(left) < rank(right);
    });
    for (int4 i = 0; i < active.getNumTrials(); ++i) active.getTrial(i) = trials[size_t(i)];
}

// Where the arguments recovered for a call without a locked prototype were, in their order: a constant keeps no storage
// of its own. Empty before they are. They line up with the call's inputs until something changes those.
inline std::vector<ghidra::VarnodeData> recoveredArguments(const ghidra::FuncCallSpecs &call) {
    using namespace ghidra;
    std::vector<VarnodeData> arguments;
    if (call.isInputActive()) return arguments;
    // Ghidra leaves the trials it made the inputs of.
    ParamActive &trials = *const_cast<FuncCallSpecs &>(call).getActiveInput();
    for (int4 i = 0; i < trials.getNumTrials(); ++i) {
        const ParamTrial &trial = trials.getTrial(i);
        if (!trial.isUsed()) return {};
        VarnodeData storage;
        storage.space = trial.getAddress().getSpace();
        storage.offset = trial.getAddress().getOffset();
        storage.size = uint4(trial.getSize());
        arguments.push_back(storage);
    }
    return arguments;
}

} // namespace rampage
