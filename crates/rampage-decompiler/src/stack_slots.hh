// Stack slots of Darwin's calling convention for AArch64, which packs named arguments on the stack but gives composites
// and unnamed arguments whole eight-byte slots. Ghidra's `<goto_stack>` knows one way for all. Ours has `align="8"`,
// which Ghidra does not look at.
#pragma once

#include "architecture.hh"
#include "modelrules.hh"
#include "prototypes.hh"

namespace rampage {

RAMPAGE_REACH(ModelRules, &ghidra::ParamListStandard::modelRules,
              std::list<ghidra::ModelRule> ghidra::ParamListStandard::*)
RAMPAGE_REACH(RuleAction, &ghidra::ModelRule::assign, ghidra::AssignAction *ghidra::ModelRule::*)

// Assigns the next stack location aligned to `slot` bytes at least, and takes up whole slots.
class GotoStackSlot : public ghidra::GotoStack {
    ghidra::int4 slot;

public:
    GotoStackSlot(const ghidra::ParamListStandard *resource, ghidra::int4 slot) : GotoStack(resource), slot(slot) {
        const ghidra::ParamEntry *stack = resource->getStackEntry();
        if (slot <= 0 || slot > 0x40000000 || (slot & (slot - 1)) != 0)
            throw ghidra::LowlevelError("goto_stack alignment must be a positive power of two");
        if (stack->getAlign() == 0 || slot % stack->getAlign() != 0)
            throw ghidra::LowlevelError("goto_stack alignment must be a multiple of the stack entry alignment");
        if (stack->getSpace()->isBigEndian())
            throw ghidra::LowlevelError("Aligned goto_stack is only supported for little-endian stack entries");
    }
    ghidra::AssignAction *clone(const ghidra::ParamListStandard *resource) const override {
        return new GotoStackSlot(resource, slot);
    }
    ghidra::uint4 assignAddress(ghidra::Datatype *type, const ghidra::PrototypePieces &, ghidra::int4,
                                ghidra::TypeFactory &, std::vector<ghidra::int4> &status,
                                ghidra::ParameterPieces &piece) const override {
        using namespace ghidra;
        const ParamEntry *stack = resource->getStackEntry();
        const int8 size = (int8(type->getSize()) + slot - 1) / slot * slot;
        int4 &next = status[size_t(stack->getGroup())];
        Address address;
        if (size <= stack->getSize())
            address = stack->getAddrBySlot(next, int4(size), std::max(type->getAlignment(), slot), false);
        // No other rule may place it: it would be somewhere the caller does not put it.
        if (address.isInvalid()) throw LowlevelError("Aligned goto_stack allocation exceeds the stack parameter range");
        piece.type = type;
        piece.addr = address;
        piece.flags = 0;
        return success;
    }
};

// Gives the rules of `model` whose `<goto_stack>` in `prototype`, the element it was read from, has an `align` a
// GotoStackSlot each.
inline void alignStackSlots(ghidra::ProtoModel &model, const ghidra::Element &prototype) {
    using namespace ghidra;
    auto *inputs = dynamic_cast<ParamListStandard *>(model.*reach(ModelInputs()));
    for (const Element *list : prototype.getChildren()) {
        if (inputs == nullptr || list->getName() != "input") continue;
        std::list<ModelRule> &rules = inputs->*reach(ModelRules());
        auto rule = rules.begin();
        for (const Element *element : list->getChildren()) {
            if (element->getName() != "rule") continue;
            if (rule == rules.end()) throw LowlevelError("Prototype model lacks rules of its specification");
            for (const Element *action : element->getChildren()) {
                if (action->getName() != "goto_stack") continue;
                for (int4 i = 0; i < action->getNumAttributes(); ++i) {
                    if (action->getAttributeName(i) != "align") continue;
                    AssignAction *&assign = (*rule).*reach(RuleAction());
                    if (dynamic_cast<GotoStack *>(assign) == nullptr)
                        throw LowlevelError("Only a goto_stack that assigns the parameter can have an alignment");
                    AssignAction *aligned = new GotoStackSlot(inputs, std::atoi(action->getAttributeValue(i).c_str()));
                    delete assign;
                    assign = aligned;
                }
            }
            ++rule;
        }
    }
}

// The same for all models of the compiler specification, and those made from them under another name.
inline void alignStackSlots(ghidra::Architecture &arch, const ghidra::Element *specification) {
    using namespace ghidra;
    if (specification == nullptr) return;
    for (const Element *element : specification->getChildren()) {
        const Element *prototype = element;
        if (element->getName() == "default_proto" && !element->getChildren().empty())
            prototype = element->getChildren().front();
        if (prototype->getName() != "prototype") continue;
        const ProtoModel *original = arch.getModel(prototype->getAttributeValue("name"));
        for (auto &model : arch.protoModels)
            if (model.second == original || (original != nullptr && model.second->getAliasParent() == original))
                alignStackSlots(*model.second, *prototype);
    }
}

} // namespace rampage
