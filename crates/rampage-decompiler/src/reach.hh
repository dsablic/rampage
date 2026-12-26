// Private members of Ghidra's classes that our code needs, reached without a change to the vendored sources.
#pragma once

#include "action.hh"
#include "context.hh"
#include "funcdata.hh"
#include "prettyprint.hh"

namespace rampage {

// A private member by a tag: C++ lets an explicit instantiation name it. One that a later Ghidra renames does not
// compile.
template <typename Tag, typename Tag::Pointer Member> struct Reach {
    friend typename Tag::Pointer reach(Tag) { return Member; }
};
#define RAMPAGE_REACH(tag, member, ...)      \
    struct tag {                             \
        using Pointer = __VA_ARGS__;         \
        friend Pointer reach(tag);           \
    };                                       \
    template struct Reach<tag, member>;

RAMPAGE_REACH(FunctionName, &ghidra::Funcdata::name, std::string ghidra::Funcdata::*)
RAMPAGE_REACH(FunctionDisplayName, &ghidra::Funcdata::displayName, std::string ghidra::Funcdata::*)
RAMPAGE_REACH(FunctionFlags, &ghidra::Funcdata::flags, ghidra::uint4 ghidra::Funcdata::*)
RAMPAGE_REACH(TypeRecoveryExceeded, ghidra::Funcdata::typerecovery_exceeded, ghidra::uint4)
RAMPAGE_REACH(DeadcodeDelays, &ghidra::Override::deadcodedelay, std::vector<ghidra::int4> ghidra::Override::*)
RAMPAGE_REACH(IndirectCalls, &ghidra::Override::indirectover,
              std::map<ghidra::Address, ghidra::Address> ghidra::Override::*)
RAMPAGE_REACH(LowLevelEmitter, &ghidra::EmitPrettyPrint::lowlevel, ghidra::Emit *ghidra::EmitPrettyPrint::*)
RAMPAGE_REACH(ContextCommits, &ghidra::ParserContext::contextcommit,
              std::vector<ghidra::ContextSet> ghidra::ParserContext::*)
RAMPAGE_REACH(MaximumRestarts, &ghidra::ActionRestartGroup::maxrestarts, ghidra::int4 ghidra::ActionRestartGroup::*)

// Renames the function where its symbol was renamed.
inline void setDisplayName(ghidra::Funcdata &function, const std::string &name) {
    function.*reach(FunctionName()) = name;
    function.*reach(FunctionDisplayName()) = name;
}

// Forgets that an earlier analysis reached the limit of type propagation, which Funcdata::clear keeps.
inline void clearTypeRecoveryExceeded(ghidra::Funcdata &function) {
    function.*reach(FunctionFlags()) &= ~reach(TypeRecoveryExceeded());
}

// The delays an earlier analysis was restarted for, to remove dead code later.
inline bool hasDeadcodeDelays(const ghidra::Override &overrides) {
    return !(overrides.*reach(DeadcodeDelays())).empty();
}
inline void clearDeadcodeDelays(ghidra::Override &overrides) { (overrides.*reach(DeadcodeDelays())).clear(); }

// Forgets the indirect calls an earlier analysis resolved.
inline void clearIndirectCalls(ghidra::Override &overrides) { (overrides.*reach(IndirectCalls())).clear(); }

// Has `actions` start over up to `count` times.
inline void setMaximumRestarts(ghidra::ActionRestartGroup &actions, ghidra::int4 count) {
    actions.*reach(MaximumRestarts()) = count;
}

// Has `printer` write its tokens to `replacement`, which it then owns.
inline void setLowLevelEmitter(ghidra::EmitPrettyPrint &printer, ghidra::Emit *replacement) {
    ghidra::Emit *&emitter = printer.*reach(LowLevelEmitter());
    delete emitter;
    emitter = replacement;
}

// Whether the instruction parsed changes the context of another one.
inline bool hasContextCommits(const ghidra::ParserContext &context) {
    return !(context.*reach(ContextCommits())).empty();
}

} // namespace rampage
