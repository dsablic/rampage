// Our own printer, p-code operations and actions, installed in place of Ghidra's through its virtual methods, so that
// the vendored sources need no change for them. Each does what the class it derives from does but for what its comment
// says. ExtendedArchitecture installs them and declares what they ask the shim.
#pragma once

#include "coreaction.hh"
#include "declared_types.hh"
#include "flow_walk.hh"
#include "funcdata.hh"
#include "printc.hh"
#include "prototypes.hh"
#include "sleigh_arch.hh"
#include "stack_slots.hh"
#include "typeop.hh"

#include <algorithm>
#include <map>
#include <sstream>
#include <set>
#include <string>
#include <vector>

namespace rampage {

// A register a call passes an argument in, whether the function called is known to read it as a parameter, and whether
// it does so whichever way it runs.
struct ConsumedArgument {
    ghidra::VarnodeData storage;
    bool reads;
    bool always;
};

// Prints comments on arguments and names what has no symbol as rampage does.
class Printer : public ghidra::PrintC {
    // Between an argument and a comment about it.
    static const ghidra::OpToken *commentSpace() {
        static const ghidra::OpToken token = {"", "", 2, 3, true, ghidra::OpToken::space, 1, 0, nullptr};
        return &token;
    }
    // TokenEmitter knows a comment in an expression by its color.
    void pushComment(const std::string &text, const ghidra::PcodeOp *op) {
        const ghidra::Varnode *none = nullptr;
        pushAtom(Atom(text, vartoken, ghidra::EmitMarkup::comment_color, op, none));
    }

protected:
    std::string genericFunctionName(const ghidra::Address &addr) override;
    void pushAnnotation(const ghidra::Varnode *vn, const ghidra::PcodeOp *op) override;
    void pushConstant(ghidra::uintb value, const ghidra::Datatype *type, tagtype tag, const ghidra::Varnode *vn,
                      const ghidra::PcodeOp *op, ghidra::uint4 displayFormat) override;

public:
    explicit Printer(ghidra::Architecture *arch) : PrintC(arch) {}
    void setEmitter(ghidra::Emit *replacement) {
        setLowLevelEmitter(*static_cast<ghidra::EmitPrettyPrint *>(emit), replacement);
    }
    void opCall(const ghidra::PcodeOp *op) override;
};

// What a format string asks for: the size it is passed in, and whether as a float.
struct FormatArgument {
    ghidra::int4 size;
    bool isFloat;
    bool operator==(const FormatArgument &other) const { return size == other.size && isFloat == other.isFloat; }
};

class ExtendedArchitecture : public ghidra::SleighArchitecture, public FunctionEntries {
    void buildInstructions(ghidra::DocumentStorage &store) override;
    void buildAction(ghidra::DocumentStorage &store) override;
    void buildTypegrp(ghidra::DocumentStorage &) override { types = new DeclaredTypes(this); }
    ghidra::Datatype *startingType(const ghidra::Funcdata &data, ghidra::Varnode *vn, ghidra::Datatype *type,
                                   bool &needsBlock) const override;

public:
    ExtendedArchitecture(const std::string &filename, const std::string &target, std::ostream *estream)
        : SleighArchitecture(filename, target, estream) {
        for (ghidra::PrintLanguage *language : printlist) delete language;
        printlist.clear();
        print = nullptr;
        printlist.push_back(new Printer(this));
        print = printlist.back();
    }

    Printer &printer() { return *static_cast<Printer *>(print); }

    // What the calls of `function` are expected to look like, while it is analyzed: called with each of its calls
    // before its inputs (false) and after its output (true) are set up; returns whether it set them.
    struct CallHint {
        const ghidra::Funcdata *function;
        bool (*apply)(ghidra::Funcdata &, ghidra::FuncCallSpecs *, bool, void *);
        void *context;
    };

    // Gives a hint for as long as it lives. A decompilation may run in the middle of another one, whose hint then holds
    // again.
    class CallHintScope {
        ExtendedArchitecture &arch;
        CallHint outer;

    public:
        CallHintScope(ExtendedArchitecture &architecture, const CallHint &hint)
            : arch(architecture), outer(architecture.callHint) {
            arch.callHint = hint;
        }
        CallHintScope(const CallHintScope &) = delete;
        CallHintScope &operator=(const CallHintScope &) = delete;
        ~CallHintScope() { arch.callHint = outer; }
    };

    bool applyCallHint(ghidra::Funcdata &function, ghidra::FuncCallSpecs *call, bool output) const {
        return callHint.function == &function && callHint.apply(function, call, output, callHint.context);
    }

    // Whether `value`, passed where the locked prototype of the function at `callee` says pointer-sized integer, may
    // still be an address. It is then taken only at the exact start of a string symbol.
    virtual bool integerPointerArgument(const ghidra::Address &callee, ghidra::uintb value) const = 0;
    // Whether the locked prototype of the function at `callee` was derived from its own use (callee inference) rather
    // than given by an analyst or a library.
    virtual bool derivedCalleePrototype(const ghidra::Address &callee) const = 0;
    // Whether the prototype of the function at `callee` is that of a known library function.
    virtual bool libraryPrototype(const ghidra::Address &callee) const = 0;
    // Whether the instruction at `site` calls the operating system.
    virtual bool systemCall(const ghidra::Address &site) const = 0;
    // The argument registers of the direct call at `site`, where its own recovery left out some the callee is known to
    // read as parameters; null where it did not.
    virtual const std::vector<ConsumedArgument> *consumedArguments(const ghidra::Address &site) const = 0;
    // Whether a direct call may pass the argument recovered at `trial` on the stack (its address is an offset from the
    // stack pointer at the callee's entry).
    virtual bool allowsStackArgument(const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) const = 0;
    // Whether the function called is known to read that argument, whichever way it runs or for a value made for it.
    virtual bool readsStackArgument(const ghidra::FuncCallSpecs &call, const ghidra::ParamTrial &trial) const = 0;
    // The name of the global at a constant's value, if the program's code makes that address; null for none.
    virtual const std::string *addressedName(ghidra::uintb value) const = 0;
    // Comments to print before and after each argument of a direct call (empty for none), by argument.
    virtual void argumentComments(const ghidra::FuncCallSpecs &call, std::vector<std::string> &before,
                                  std::vector<std::string> &after) const = 0;
    // How many arguments a variadic call passes at most after the fixed ones, whose trials `active` holds, or -1 for
    // any number.
    virtual ghidra::int4 optionalArguments(const ghidra::FuncCallSpecs &call, ghidra::ParamActive &active) const = 0;
    // The arguments that the format string asks for that `format`, an argument of a call, points to; false where it is
    // none.
    virtual bool formatArguments(const ghidra::FuncCallSpecs &call, const ghidra::Varnode *format,
                                 std::vector<FormatArgument> &asked) const = 0;
    // The core registers for arguments, where the convention passes optional ones on the stack though registers are left
    // (Apple's on ARM64); else none.
    std::vector<ghidra::VarnodeData> formatRegisters;
    // Where a call passes its optional arguments: in slots of `size` bytes, `registers` and then the stack from
    // `stackStart`. 32-bit systems take them in order, whatever their type: one of 8 bytes takes two slots, the first of
    // them even where the convention aligns it. With `floats`, floats have registers of their own. No stack: another
    // convention.
    struct ArgumentSlots {
        std::vector<ghidra::VarnodeData> registers, floats;
        ghidra::int4 size = 4;
        ghidra::AddrSpace *stack = nullptr;
        ghidra::uintb stackStart = 0;
        bool aligned = false;
    } argumentSlots;
    // Whether a function returns a value of one register in the given storage.
    virtual bool isResultRegister(const ghidra::Address &loc, ghidra::int4 size) const = 0;
    // The registers callers of the function at `entry` read as its result, where that is known.
    virtual const std::vector<ghidra::VarnodeData> &callersResults(const ghidra::Address &entry) const = 0;
    bool callersReadResult(const ghidra::Address &entry, const ghidra::Address &loc, ghidra::int4 size) const {
        const std::vector<ghidra::VarnodeData> &results = callersResults(entry);
        return std::any_of(results.begin(), results.end(), [&](const ghidra::VarnodeData &result) {
            // A part of a core register counts too; a half of `d0` is another register.
            return result.getAddr() == loc
                && (result.size == ghidra::uint4(size)
                    || (ghidra::uint4(size) < result.size && !(floatRegisterTyping && result.size == 8)));
        });
    }
    // The first of each two float registers the function at `entry` reads as the double it was entered with.
    virtual std::vector<ghidra::Address> readsDoubles(const ghidra::Address &entry) const = 0;
    // The walk the translator hands the instructions to (followFlow); null where none is.
    virtual FlowWalk *&flowWalk() const = 0;
    // Whether every caller of the function at `entry` is known and none reads what it leaves in the given storage.
    virtual bool callersIgnoreResult(const ghidra::Address &entry, const ghidra::Address &loc,
                                     ghidra::int4 size) const = 0;

    // Whether what the function at `entry` leaves in its first float register is known to be no half of a wider value.
    virtual bool returnsOneFloatRegister(const ghidra::Address &entry) const = 0;

    // Whether functions pass floats in the float registers of their calling convention (hard-float ARM). Under a
    // soft-float ABI a value found in one is only scratch.
    bool floatRegisterTyping = false;
    // Whether the parameters found in core registers come before those in float registers. Ghidra's conventions for
    // 32-bit ARM list float registers first, which would make `this` of a method that takes floats a later parameter.
    bool coreRegistersFirst = false;
    // How many bytes of an argument register a caller extends a narrower integer to, or 0 where it is what the
    // compiler specification says, which can name whole registers only. On Darwin the upper half is undefined.
    ghidra::int4 extendedArgumentBytes() const {
        static const std::string darwin = ":apple";
        const bool isDarwin = archid.compare(0, 8, "AARCH64:") == 0 && archid.size() > darwin.size()
            && archid.compare(archid.size() - darwin.size(), darwin.size(), darwin) == 0;
        return isDarwin ? 4 : 0;
    }

    // What the global pointer register of every function holds (MIPS `gp`), where that is known: null without a space.
    ghidra::VarnodeData globalPointerRegister{nullptr, 0, 0};
    ghidra::uintb globalPointer = 0;

    // The argument registers that indirect calls go through, by function and call (RecoverArguments).
    std::map<ghidra::Address, std::map<ghidra::Address, ghidra::Address>> callRegisters;
    // Instructions that push argument registers along with others, and those that pop only the last one so
    // (noteRegisterSaves).
    std::set<ghidra::Address> registerSaves, registerRestores;

    // Where the indirect jumps of a function being decompiled go, by its entry and theirs (ResolveCalls).
    std::map<ghidra::Address, std::map<ghidra::Address, ghidra::Address>> resolvedJumps;

    // The cases of the switches of each function that Ghidra may not find the end of (rampage_decomp_switch_cases).
    // An entry equal to the jump's own address is no case.
    struct SwitchCases {
        ghidra::uintb jump;
        bool bounded;  // Something bounds the index, so the table ends here.
        std::vector<ghidra::uintb> targets;
    };
    std::map<ghidra::uintb, std::vector<SwitchCases>> switchCases;
    // Whether Ghidra found no target of the table that the known cases lack. An override holds the known ones.
    static bool agrees(const SwitchCases &cases, const ghidra::JumpTable &table) {
        if (table.isOverride()) return true;
        for (ghidra::int4 entry = 0; entry < table.numEntries(); ++entry) {
            const ghidra::uintb target = table.getAddressByIndex(entry).getOffset();
            if (target == cases.jump
                || std::find(cases.targets.begin(), cases.targets.end(), target) == cases.targets.end())
                return false;
        }
        return table.numEntries() != 0;
    }
    bool contradictsCases(const ghidra::Address &function, const ghidra::JumpTable &table) const override {
        const auto switches = switchCases.find(function.getOffset());
        return switches != switchCases.end()
            && std::any_of(switches->second.begin(), switches->second.end(), [&](const SwitchCases &cases) {
                   return cases.jump == table.getOpAddress().getOffset() && !agrees(cases, table);
               });
    }
    const ghidra::Address *resolvedJump(const ghidra::Address &caller, const ghidra::Address &site) const override {
        const auto jumps = resolvedJumps.find(caller);
        if (jumps == resolvedJumps.end()) return nullptr;
        const auto found = jumps->second.find(site);
        return found == jumps->second.end() ? nullptr : &found->second;
    }
    const ghidra::Address *callRegister(const ghidra::Address &function, const ghidra::Address &site) const {
        const auto calls = callRegisters.find(function);
        if (calls == callRegisters.end()) return nullptr;
        const auto found = calls->second.find(site);
        return found == calls->second.end() ? nullptr : &found->second;
    }

    // The functions found to return a value in a float register that nothing locks, by entry (RecoverResult).
    std::set<ghidra::Address> floatResults;

    // Evidence from elsewhere of the type of a value of `function` (null for none), which locks nothing. Whoever sets
    // it takes it back before its context ends, with null.
    using InferenceHint = ghidra::Datatype *(*)(const ghidra::Funcdata &, const ghidra::Varnode *, void *);
    void setInferenceHint(const ghidra::Funcdata *function, InferenceHint hint, void *context) {
        if (hint == nullptr) inferenceHints.erase(function);
        else inferenceHints[function] = {hint, context};
    }
    ghidra::Datatype *inferenceHint(const ghidra::Funcdata &function, const ghidra::Varnode *value) const {
        auto found = inferenceHints.find(&function);
        return found == inferenceHints.end() ? nullptr : found->second.first(function, value, found->second.second);
    }

private:
    CallHint callHint{nullptr, nullptr, nullptr};
    std::map<const ghidra::Funcdata *, std::pair<InferenceHint, void *>> inferenceHints;
};

inline const ExtendedArchitecture &extended(const ghidra::Architecture *arch) {
    return *static_cast<const ExtendedArchitecture *>(arch);
}

inline ghidra::Datatype *inferenceHint(const ghidra::Funcdata &function, const ghidra::Varnode *value) {
    return extended(function.getArch()).inferenceHint(function, value);
}

// Gives Ghidra the cases of those switches whose table it finds no end of: of a jump it has no table for, or one with a
// target that is not among the known ones. Returns whether there are any; the flow must then be followed again, from
// the start. Ghidra keeps what it is given when the analysis starts over. `given` has the jumps already done here, so
// that a table Ghidra has no use for is not given again, and those that are no switch.
inline bool giveSwitchCases(ghidra::Funcdata &data, const ExtendedArchitecture &arch,
                            std::set<ghidra::Address> &given) {
    using namespace ghidra;
    const auto switches = arch.switchCases.find(data.getAddress().getOffset());
    // To recover one switch, Ghidra works on a copy of the flow so far.
    if (switches == arch.switchCases.end() || data.isJumptableRecoveryOn()) return false;
    AddrSpace *code = data.getAddress().getSpace();
    struct Wanted {
        bool bounded;
        std::vector<Address> targets;
    };
    std::map<Address, Wanted> wanted;
    for (const ExtendedArchitecture::SwitchCases &cases : switches->second) {
        const Address jump(code, cases.jump);
        if (given.count(jump) != 0) continue;
        if (data.beginOp(jump) == data.endOp(jump)) continue;  // Not reached, perhaps for lack of another one's cases
        std::vector<Address> targets;
        for (const uintb target : cases.targets)
            targets.push_back(target == cases.jump ? Address() : Address(code, target));
        bool agrees = false;
        for (int4 i = 0; i < data.numJumpTables(); ++i) {
            const JumpTable *table = data.getJumpTable(i);
            if (table->getOpAddress() == jump) agrees = ExtendedArchitecture::agrees(cases, *table);
        }
        if (!agrees) wanted.emplace(jump, Wanted{cases.bounded, std::move(targets)});
    }
    if (wanted.empty()) return false;
    data.getArch()->clearAnalysis(&data);
    for (const auto &cases : wanted) {
        JumpTable *table = data.installJumpTable(cases.first);
        table->setOverride(cases.second.targets, Address(), 0, 0);
        if (cases.second.bounded) table->setEndKnown();
        given.insert(cases.first);
    }
    return true;
}

// Runs `follow`, which has Ghidra follow the flow of `data`, with a FlowWalk for it. Ghidra may do so for another
// function meanwhile. Throws FlowTooLarge where the function has more operations than `limit`, if that is not 0.
template <typename Follow> void walkFlow(ghidra::Funcdata &data, Follow follow, size_t limit = 0) {
    const ExtendedArchitecture &arch = extended(data.getArch());
    struct Scope {
        FlowWalk *&current;
        FlowWalk *outer;
        Scope(FlowWalk *&current, FlowWalk *walk) : current(current), outer(current) { current = walk; }
        ~Scope() { current = outer; }
    };
    std::set<ghidra::Address> given;
    std::map<ghidra::Address, ghidra::Address> tableCalls;
    while (true) {
        FlowWalk walk(data, arch, arch, tableCalls, limit);
        const size_t known = tableCalls.size();
        try {
            Scope scope(arch.flowWalk(), &walk);
            follow();
        } catch (const FlowTooLarge &) {
            throw;
        } catch (const ghidra::LowlevelError &) {  // Such as from checkTables, or cases outside the code
            if (tableCalls.size() != known) {
                for (const auto &call : tableCalls) given.insert(call.first);
                data.getArch()->clearAnalysis(&data);
                continue;
            }
            if (giveSwitchCases(data, arch, given)) continue;
            throw;
        }
        if (giveSwitchCases(data, arch, given)) continue;
        walk.markHalts();
        return;
    }
}

inline void followFlow(ghidra::Funcdata &data, const ghidra::Address &low, const ghidra::Address &high,
                       size_t limit = 0) {
    walkFlow(data, [&]() { data.followFlow(low, high); }, limit);
}

// Records the instructions of a function just followed that push argument registers along with others
// (`push {r3, r4, r5, lr}`, where r3 only keeps the stack aligned): what they store is saved, not passed. An instruction
// that stores without moving the stack pointer may pass what it stores (`stm sp, {r3, r4}`), as does a push of one.
// Popped before a jump to another function, the last one alone is the same filler; any other (`pop {r0, lr}`), and
// several, may be the arguments, kept across a call.
inline void noteRegisterSaves(const ghidra::Funcdata &data) {
    using namespace ghidra;
    ExtendedArchitecture *arch = static_cast<ExtendedArchitecture *>(data.getArch());
    const AddrSpace *stack = arch->getStackSpace();
    if (arch->defaultfp == nullptr || stack == nullptr || stack->numSpacebase() == 0) return;
    const VarnodeData &pointer = stack->getSpacebase(0);
    struct Transfer {
        int4 arguments = 0, others = 0;
        bool last = false;
        void count(const ProtoModel *model, const Varnode *value) {
            if (value->getSpace()->getType() != IPTR_PROCESSOR) return;
            const bool argument = model->possibleInputParam(value->getAddr(), value->getSize());
            (argument ? arguments : others) += 1;
            last = last || (argument
                && !model->possibleInputParam(value->getAddr() + value->getSize(), value->getSize()));
        }
    };
    std::set<Address> moves;
    std::map<Address, Transfer> stores, loads;
    for (auto iter = data.beginOpAll(); iter != data.endOpAll(); ++iter) {
        const PcodeOp *op = iter->second;
        const Varnode *out = op->getOut();
        if (out != nullptr && out->getSpace() == pointer.space && out->getOffset() == pointer.offset)
            moves.insert(op->getAddr());
        if (op->code() == CPUI_STORE) stores[op->getAddr()].count(arch->defaultfp, op->getIn(2));
        if (op->code() == CPUI_LOAD) loads[op->getAddr()].count(arch->defaultfp, out);
    }
    for (const auto &[address, stored] : stores)
        if (stored.arguments != 0 && stored.others != 0 && moves.count(address) != 0)
            arch->registerSaves.insert(address);
    for (const auto &[address, loaded] : loads)
        if (loaded.arguments == 1 && loaded.last && loaded.others != 0 && moves.count(address) != 0)
            arch->registerRestores.insert(address);
}

// Follows the function's flow, where that is not done yet, with a FlowWalk.
class StartAnalysis : public ghidra::ActionStart {
public:
    explicit StartAnalysis(const std::string &group) : ActionStart(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new StartAnalysis(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        ghidra::int4 result = 0;
        walkFlow(data, [&]() { result = ActionStart::apply(data); });
        noteRegisterSaves(data);
        return result;
    }
};

// Starts the analysis over when an indirect jump turns out to go to a function, such as an import through its slot, so
// that the jump is a call followed by a return from the start (FlowWalk). Ghidra makes one it finds no switch for a
// call too, but with a warning, and without the result the callee leaves to this function's caller.
class ResolveCalls : public ghidra::ActionDeindirect {
public:
    explicit ResolveCalls(const std::string &group) : ActionDeindirect(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new ResolveCalls(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        std::vector<const FuncCallSpecs *> jumps;
        for (int4 i = 0; arch.jumpsCallFunctions() && !data.isJumptableRecoveryOn() && i < data.numCalls(); ++i) {
            const FuncCallSpecs *call = data.getCallSpecs(i);
            if (call->isBadJumpTable() && call->getOp()->code() == CPUI_CALLIND) jumps.push_back(call);
        }
        const int4 result = ActionDeindirect::apply(data);
        for (const FuncCallSpecs *call : jumps) {
            if (call->getOp()->code() != CPUI_CALL || call->getEntryAddress() == data.getAddress()) continue;
            static_cast<ExtendedArchitecture *>(data.getArch())
                ->resolvedJumps[data.getAddress()][call->getOp()->getAddr()] = call->getEntryAddress();
            // The calls it found to be direct are to be found again: from the start, one through a saved register would
            // no longer count as a use of it.
            clearIndirectCalls(data.getOverride());
            data.setRestartPending(true);
        }
        return result;
    }
};

// Takes an indirect jump Ghidra found no switch for as the call it is, without its warnings, where a function ends with
// a call through a pointer: the stack is as it was on entry, and the target is a pointer as it was loaded or passed,
// not one that an index chose, which may be a switch that was lost.
class NameVariables : public ghidra::ActionNameVars {
    // The value behind copies, casts and the mask of an instruction set's low bits.
    static const ghidra::Varnode *copied(const ghidra::Varnode *vn) {
        using namespace ghidra;
        for (int4 depth = 0; depth < 32 && vn->isWritten(); ++depth) {
            const PcodeOp *def = vn->getDef();
            const bool masked = def->code() == CPUI_INT_AND && def->getIn(1)->isConstant();
            if (!masked && def->code() != CPUI_COPY && def->code() != CPUI_CAST && def->code() != CPUI_INDIRECT) break;
            vn = def->getIn(0);
        }
        return vn;
    }

    // The pointer `vn` is a fixed, small distance from; a larger one is the address of a table.
    static const ghidra::Varnode *pointer(const ghidra::Varnode *vn) {
        using namespace ghidra;
        constexpr intb limit = 0x100000;
        for (int4 depth = 0; depth < 32; ++depth) {
            vn = copied(vn);
            if (!vn->isWritten()) break;
            const PcodeOp *def = vn->getDef();
            const OpCode code = def->code();
            if (code != CPUI_INT_ADD && code != CPUI_PTRSUB && code != CPUI_PTRADD) break;
            const Varnode *step = def->getIn(1);
            if (!step->isConstant()) break;
            intb distance = sign_extend(intb(step->getOffset()), step->getSize() * 8 - 1);
            if (distance <= -limit || distance >= limit) break;
            if (code == CPUI_PTRADD) distance *= intb(def->getIn(2)->getOffset());
            if (distance <= -limit || distance >= limit) break;
            vn = def->getIn(0);
        }
        return vn;
    }

    // Whether `target` is a pointer to a function on every path.
    static bool isPlainPointer(const ghidra::Funcdata &data, const ghidra::Varnode *target) {
        using namespace ghidra;
        std::set<std::pair<const Varnode *, bool>> visited;
        std::vector<std::pair<const Varnode *, bool>> pending{{target, false}};
        while (!pending.empty()) {
            const bool address = pending.back().second;
            const Varnode *vn = address ? pointer(pending.back().first) : copied(pending.back().first);
            pending.pop_back();
            if (!visited.insert({vn, address}).second) continue;
            if (visited.size() > 256) return false;
            if (vn->isConstant()) {
                if (!address) return false;
                continue;
            }
            if (!vn->isWritten()) {
                // What a register holds that no caller passes anything in comes from a part of a larger function.
                if (vn->isPersist() || vn->getSpace()->getType() == IPTR_SPACEBASE) continue;
                const FuncProto &prototype = data.getFuncProto();
                if (address ? prototype.hasEffect(vn->getAddr(), vn->getSize()) == EffectRecord::unaffected
                            : !prototype.possibleInputParam(vn->getAddr(), vn->getSize()))
                    return false;
                continue;
            }
            const PcodeOp *def = vn->getDef();
            switch (def->code()) {
            case CPUI_CALL:
            case CPUI_CALLIND: break;
            case CPUI_LOAD:
                // What the address was itself loaded from does not matter.
                if (!address) pending.push_back({def->getIn(1), true});
                break;
            case CPUI_MULTIEQUAL:
                for (int4 i = 0; i < def->numInput(); ++i) pending.push_back({def->getIn(i), address});
                break;
            default: return false;
            }
        }
        return true;
    }

    static void dropWarnings(const ghidra::Funcdata &data, const ghidra::Address &jump) {
        ghidra::CommentDatabase &comments = *data.getArch()->commentdb;
        std::vector<ghidra::Comment *> dropped;
        for (auto at = comments.beginComment(data.getAddress()); at != comments.endComment(data.getAddress()); ++at) {
            const std::string &text = (*at)->getText();
            if ((*at)->getAddr() == jump
                && (text.find("Could not recover jumptable") != std::string::npos
                    || text.find("Treating indirect jump as call") != std::string::npos))
                dropped.push_back(*at);
        }
        for (ghidra::Comment *comment : dropped) comments.deleteComment(comment);
    }

public:
    explicit NameVariables(const std::string &group) : ActionNameVars(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new NameVariables(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        for (int4 i = 0; i < data.numCalls(); ++i) {
            FuncCallSpecs *call = data.getCallSpecs(i);
            const PcodeOp *op = call->getOp();
            if (!call->isBadJumpTable() || op->code() != CPUI_CALLIND || call->getSpacebaseOffset() != 0) continue;
            if (!isPlainPointer(data, op->getIn(0))) continue;
            call->setBadJumpTable(false);
            dropWarnings(data, op->getAddr());
        }
        return ActionNameVars::apply(data);
    }
};

// Reads constants from read-only memory while the targets of an indirect jump are looked for, whether or not the C
// shows them so (`readonlypropagate`). A loop may enter its switch with a value it knows, and the jump then goes to one
// known entry of the table, which Ghidra takes for unknown where the entry is not the target itself but added to an
// address.
class FoldTableEntries : public ghidra::ActionVarnodeProps {
public:
    explicit FoldTableEntries(const std::string &group) : ActionVarnodeProps(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new FoldTableEntries(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        struct Folding {
            bool &enabled;
            const bool before;
            ~Folding() { enabled = before; }
        } folding{data.getArch()->readonlypropagate, data.getArch()->readonlypropagate};
        folding.enabled |= data.isJumptableRecoveryOn();
        return ActionVarnodeProps::apply(data);
    }
};

// Whether a value a function of this prototype takes in this storage is a float unless something says otherwise.
inline bool isFloatRegisterInput(const ghidra::FuncProto &prototype, const ghidra::Address &loc, ghidra::int4 size) {
    return (size == 4 || size == 8) && prototype.hasModel() && extended(prototype.getArch()).floatRegisterTyping
        && hasFloatRegister(prototype, loc, size);
}

// Derives the parameters from the trials as the calling convention does, in rampage's order.
inline void deriveInputMap(const ghidra::FuncProto &prototype, ghidra::ParamActive &active) {
    prototype.deriveInputMap(&active);
    if (extended(prototype.getArch()).coreRegistersFirst) sortCoreBeforeFloat(active);
}

// Whether a function of this prototype takes a double in the float register at `low` and the next one, which the
// conventions of hard-float ARM list one by one (`d0` is `s0` and `s1`).
inline bool passesDouble(const ghidra::FuncProto &prototype, const ghidra::Address &low) {
    return !low.isInvalid() && !low.isBigEndian() && low.getOffset() % 8 == 0
        && isFloatRegisterInput(prototype, low, 4) && isFloatRegisterInput(prototype, low + 4, 4)
        && !isFloatRegisterInput(prototype, low, 8);
}

// The value `vn` is where it is a half of two that were joined, however often; else `vn`.
inline ghidra::Varnode *writtenHalf(ghidra::Varnode *vn) {
    using namespace ghidra;
    for (int4 depth = 0; depth < 32 && vn->isWritten() && vn->getDef()->code() == CPUI_SUBPIECE; ++depth) {
        const uintb offset = vn->getDef()->getIn(1)->getOffset();
        PcodeOp *join = vn->getDef()->getIn(0)->getDef();
        while (join != nullptr && join->code() == CPUI_COPY) join = join->getIn(0)->getDef();
        if (join == nullptr || join->code() != CPUI_PIECE) break;
        Varnode *low = join->getIn(1), *high = join->getIn(0);
        if (offset == 0 && low->getSize() == vn->getSize()) vn = low;
        else if (offset == uintb(low->getSize()) && high->getSize() == vn->getSize()) vn = high;
        else break;
    }
    return vn;
}

// Whether `vn`, two float registers, was written as one value on some path and is not two values on any.
inline bool writtenWhole(const ghidra::Varnode *vn) {
    using namespace ghidra;
    std::set<const Varnode *> visited{vn};
    std::vector<const Varnode *> pending{vn};
    bool written = false;
    while (!pending.empty()) {
        const Varnode *value = pending.back();
        pending.pop_back();
        if (visited.size() > 256) return false;
        if (!value->isWritten()) continue;
        const PcodeOp *def = value->getDef();
        if (def->code() == CPUI_INDIRECT || def->code() == CPUI_PIECE) return false;
        if (def->code() != CPUI_MULTIEQUAL) {
            written = true;
            continue;
        }
        for (int4 i = 0; i < def->numInput(); ++i)
            if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
    }
    return written;
}

inline std::string Printer::genericFunctionName(const ghidra::Address &addr) {
    std::string name;
    glb->nameFunction(addr, name);
    return name;
}

// A volatile access with no symbol takes the global scope's name for its address, as a global variable there would (a
// named region gives `periph_40011000`; otherwise the same `Ram40011000`).
inline void Printer::pushAnnotation(const ghidra::Varnode *vn, const ghidra::PcodeOp *op) {
    using namespace ghidra;
    if (vn->getSpace() == glb->getDefaultDataSpace()) {
        int4 size = 0;
        if (op->code() == CPUI_CALLOTHER)
            size = glb->userops.getOp(int4(op->getIn(0)->getOffset()))->extractAnnotationSize(vn, op);
        const Scope *scope = op->getParent()->getFuncdata()->getScopeLocal();
        if (scope->queryContainer(vn->getAddr(), size != 0 ? size : 1, op->getAddr()) == nullptr
            && glb->translate->getRegisterName(vn->getSpace(), vn->getOffset(), size != 0 ? size : vn->getSize())
                   .empty()) {
            int4 index = 0;
            std::string name = glb->symboltab->getGlobalScope()->buildVariableName(
                vn->getAddr(), op->getAddr(), nullptr, index, Varnode::persist);
            if (!name.empty()) {
                pushAtom(Atom(name, vartoken, EmitMarkup::special_color, op, vn));
                return;
            }
        }
    }
    PrintC::pushAnnotation(vn, op);
}

inline void Printer::opCall(const ghidra::PcodeOp *op) {
    using namespace ghidra;
    const Varnode *target = op->getIn(0);
    const int4 count = op->numInput() - 1;
    if (count == 0 || target->getSpace()->getType() != IPTR_FSPEC) return PrintC::opCall(op);
    const FuncCallSpecs *call = FuncCallSpecs::getFspecFromConst(target->getAddr());
    std::vector<std::string> before(count), after(count);
    extended(glb).argumentComments(*call, before, after);
    auto empty = [](const std::string &text) { return text.empty(); };
    if (std::all_of(before.begin(), before.end(), empty) && std::all_of(after.begin(), after.end(), empty))
        return PrintC::opCall(op);

    pushOp(&function_call, op);
    std::string name = call->getName();
    if (name.empty()) name = genericFunctionName(call->getEntryAddress());
    else if (call->getFuncdata() != nullptr) pushSymbolScope(call->getFuncdata()->getSymbol());
    pushAtom(Atom(name, functoken, EmitMarkup::funcname_color, op, static_cast<const Funcdata *>(nullptr)));
    for (int4 i = 0; i < count; ++i) {
        if (i < count - 1) pushOp(&comma, op);
        if (!after[i].empty()) pushOp(commentSpace(), op);
        if (!before[i].empty()) {
            pushOp(commentSpace(), op);
            pushComment(before[i], op);
        }
        pushVn(op->getIn(i + 1), op, mods);
        recurse();  // The argument before what follows it
        if (!after[i].empty()) pushComment(after[i], op);
    }
}

// Types what a hard-float call passes in float registers, and takes the hint for what a call returns.
class CallOperation : public ghidra::TypeOpCall {
public:
    explicit CallOperation(ghidra::TypeFactory *types) : TypeOpCall(types) {}

    ghidra::Datatype *getInputLocal(const ghidra::PcodeOp *op, ghidra::int4 slot) const override {
        using namespace ghidra;
        const Varnode *target = op->getIn(0);
        if (slot == 0 || target->getSpace()->getType() != IPTR_FSPEC) return TypeOpCall::getInputLocal(op, slot);
        const FuncCallSpecs *call = FuncCallSpecs::getFspecFromConst(target->getAddr());
        const int4 size = op->getIn(slot)->getSize();
        const ProtoParameter *param = call->getParam(slot - 1);
        if (param != nullptr && param->isTypeLocked()) {
            // An undefined parameter type locked from a derived prototype (callee inference, never an analyst's or a
            // library's lock) still lets a VFP argument be a float.
            const Datatype *type = param->getType();
            if (type->getMetatype() == TYPE_UNKNOWN && type->getSize() == size
                && extended(tlst->getArch()).derivedCalleePrototype(call->getEntryAddress())
                && isFloatRegisterInput(*call, param->getAddress(), param->getSize()))
                return tlst->getBase(size, TYPE_FLOAT);
            return TypeOpCall::getInputLocal(op, slot);
        }
        if (param != nullptr && param->isThisPointer()) {
            const Datatype *type = param->getType();
            if (type->getMetatype() == TYPE_PTR
                && static_cast<const TypePointer *>(type)->getPtrTo()->getMetatype() == TYPE_STRUCT)
                return TypeOpCall::getInputLocal(op, slot);
        }
        // An unlocked argument recovered from a hard-float VFP argument register is a float of its size (a constant
        // argument then prints as one); any more specific use of the value still wins.
        if ((size == 4 || size == 8) && extended(tlst->getArch()).floatRegisterTyping) {
            const std::vector<VarnodeData> arguments = recoveredArguments(*call);
            if (int4(arguments.size()) == op->numInput() - 1 && int4(arguments[slot - 1].size) == size) {
                const Address storage = arguments[slot - 1].getAddr();
                if (isFloatRegisterInput(*call, storage, size) || (size == 8 && passesDouble(*call, storage)))
                    return tlst->getBase(size, TYPE_FLOAT);
            }
        }
        return TypeOpCall::getInputLocal(op, slot);
    }

    // Native output-token/cast inference must see the same unlocked evidence as type propagation. Otherwise cast
    // insertion replaces the hinted CALL output with an unknown-typed temporary.
    ghidra::Datatype *getOutputLocal(const ghidra::PcodeOp *op) const override {
        using namespace ghidra;
        Datatype *type = TypeOpCall::getOutputLocal(op);
        const Varnode *target = op->getIn(0);
        if (target->getSpace()->getType() != IPTR_FSPEC || op->getOut() == nullptr || op->getParent() == nullptr
            || FuncCallSpecs::getFspecFromConst(target->getAddr())->isOutputLocked()) return type;
        Datatype *hint = inferenceHint(*op->getParent()->getFuncdata(), op->getOut());
        if (hint == nullptr || hint->getSize() != op->getOut()->getSize()) return type;
        return hint->typeOrder(*type) < 0 ? hint : type;
    }
};

// What a LOAD or a STORE says of its pointer: a vector-width copy (`movups xmm0,[rdi]`) moves bytes of no known type;
// the pointer is to the first of them, not to an array the width of the register, which would outrank what the
// pointer's other uses say.
inline ghidra::Datatype *accessedType(ghidra::Datatype *type) {
    using namespace ghidra;
    if (type->getMetatype() != TYPE_ARRAY) return type;
    Datatype *element = static_cast<TypeArray *>(type)->getBase();
    return element->getMetatype() == TYPE_UNKNOWN ? element : type;
}

class LoadOperation : public ghidra::TypeOpLoad {
public:
    explicit LoadOperation(ghidra::TypeFactory *types) : TypeOpLoad(types) {}
    ghidra::Datatype *propagateType(ghidra::Datatype *type, ghidra::PcodeOp *op, ghidra::Varnode *in,
                                    ghidra::Varnode *out, ghidra::int4 inslot, ghidra::int4 outslot) override {
        return TypeOpLoad::propagateType(inslot == -1 ? accessedType(type) : type, op, in, out, inslot, outslot);
    }
};

class StoreOperation : public ghidra::TypeOpStore {
public:
    explicit StoreOperation(ghidra::TypeFactory *types) : TypeOpStore(types) {}
    ghidra::Datatype *propagateType(ghidra::Datatype *type, ghidra::PcodeOp *op, ghidra::Varnode *in,
                                    ghidra::Varnode *out, ghidra::int4 inslot, ghidra::int4 outslot) override {
        return TypeOpStore::propagateType(inslot == 2 ? accessedType(type) : type, op, in, out, inslot, outslot);
    }
};

// Starts a trial for each register the callee is known to read as a parameter, also where the caller never names it,
// and applies the hints on calls.
class LinkCalls : public ghidra::ActionFuncLink {
    // Gives a call the function ends with (Architecture::jumpResult) the double it is known to return: from the two
    // registers Ghidra takes the second for something the call only left there, and the first for the result.
    static bool returnDouble(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        const VarnodeData *result = extended(data.getArch()).jumpResult(data.getAddress(), call->getEntryAddress());
        if (result == nullptr || result->size != 8 || !isFloatRegisterInput(*call, result->getAddr(), 4)) return false;
        ParameterPieces output;
        output.addr = result->getAddr();
        output.type = data.getArch()->types->getBase(8, TYPE_FLOAT);
        output.flags = 0;
        call->setOutput(output);
        data.newVarnodeOut(8, output.addr, call->getOp());
        return true;
    }

public:
    explicit LinkCalls(const std::string &group) : ActionFuncLink(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new LinkCalls(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        // Before Ghidra's own, which adds the stack placeholder behind them.
        for (int4 i = 0; i < data.numCalls(); ++i) {
            FuncCallSpecs *call = data.getCallSpecs(i);
            if (call->isInputLocked() || call->isDotdotdot()) continue;
            PcodeOp *op = call->getOp();
            const std::vector<ConsumedArgument> *consumed =
                call->getEntryAddress().isInvalid() ? nullptr : arch.consumedArguments(op->getAddr());
            if (consumed != nullptr) {
                for (const ConsumedArgument &argument : *consumed) {
                    const VarnodeData &storage = argument.storage;
                    call->getActiveInput()->registerTrial(storage.getAddr(), storage.size);
                    data.opInsertInput(op, data.newVarnode(storage.size, storage.getAddr()), op->numInput());
                }
            }
            arch.applyCallHint(data, call, false);
        }
        int4 result = ActionFuncLink::apply(data);
        for (int4 i = 0; i < data.numCalls(); ++i) {
            FuncCallSpecs *call = data.getCallSpecs(i);
            if (!call->isOutputLocked() && (arch.applyCallHint(data, call, true) || returnDouble(data, call)))
                call->clearActiveOutput();
        }
        return result;
    }
};

// Counts a double the function was entered with, and what is made from it, among the values a call can pass on, as
// Ghidra does other parameters.
class MarkParameters : public ghidra::ActionDirectWrite {
    bool throughCalls;

public:
    MarkParameters(const std::string &group, bool throughCalls)
        : ActionDirectWrite(group, throughCalls), throughCalls(throughCalls) {}
    // Of the two that Ghidra runs, only the first follows a value through calls.
    explicit MarkParameters(const std::string &group) : MarkParameters(group, group == "protorecovery_a") {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new MarkParameters(getGroup(), throughCalls) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        const int4 result = ActionDirectWrite::apply(data);
        std::vector<Varnode *> pending;
        for (auto iter = data.beginDef(Varnode::input); iter != data.endDef(Varnode::input); ++iter)
            if ((*iter)->getSize() == 8 && passesDouble(data.getFuncProto(), (*iter)->getAddr())) {
                (*iter)->setDirectWrite();
                pending.push_back(*iter);
            }
        while (!pending.empty()) {
            const Varnode *value = pending.back();
            pending.pop_back();
            for (auto iter = value->beginDescend(); iter != value->endDescend(); ++iter) {
                PcodeOp *op = *iter;
                if (!op->isAssignment() || op->getOut()->isDirectWrite()) continue;
                op->getOut()->setDirectWrite();
                if (throughCalls || op->code() != CPUI_INDIRECT || op->isIndirectStore())
                    pending.push_back(op->getOut());
            }
        }
        return result;
    }
};

// The trials with a value of their own, by register.
inline std::vector<ghidra::Address> activeTrials(ghidra::ParamActive *active) {
    std::vector<ghidra::Address> found;
    for (ghidra::int4 i = 0; i < active->getNumTrials(); ++i)
        if (active->getTrial(i).isActive()) found.push_back(active->getTrial(i).getAddress());
    return found;
}

// Of the float registers without a value (not in `seen`) that Ghidra fills in before a double, leaves out one that only
// aligns it, and makes two that a double would be in one: `doubles` are the low halves of those there are.
inline void dropGaps(std::vector<ghidra::Address> &doubles, const std::vector<ghidra::Address> &seen,
                     ghidra::ParamActive *active) {
    using namespace ghidra;
    const auto filled = [&](const Address &address) -> ParamTrial * {
        if (std::find(seen.begin(), seen.end(), address) != seen.end()) return nullptr;
        for (int4 i = 0; i < active->getNumTrials(); ++i)
            if (active->getTrial(i).getAddress() == address && active->getTrial(i).isUsed())
                return &active->getTrial(i);
        return nullptr;
    };
    for (size_t i = 0; i < doubles.size(); ++i) {
        const Address low = doubles[i];
        if (low.getOffset() < 8) continue;
        ParamTrial *high = filled(low - 4), *before = filled(low - 8);
        if (high == nullptr) continue;
        high->markNoUse();
        if (before == nullptr) continue;
        before->setAddress(low - 8, 8);
        doubles.push_back(low - 8);
    }
}

// Whether `vn` is the global pointer on some path, also where calls came in between.
inline bool mayBeGlobalPointer(const ghidra::Varnode *vn, ghidra::uintb pointer) {
    using namespace ghidra;
    std::set<const Varnode *> visited{vn};
    std::vector<const Varnode *> pending{vn};
    while (!pending.empty() && visited.size() <= 256) {
        const Varnode *value = pending.back();
        pending.pop_back();
        if (value->isConstant() && value->getOffset() == pointer) return true;
        if (!value->isWritten()) continue;
        const PcodeOp *def = value->getDef();
        int4 count = 0;
        if (def->code() == CPUI_MULTIEQUAL) count = def->numInput();
        else if (def->code() == CPUI_COPY) count = 1;
        else if (def->code() == CPUI_INDIRECT && !def->isIndirectCreation()) count = 1;
        for (int4 i = 0; i < count; ++i)
            if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
    }
    return false;
}

// Keeps the arguments a callee is known to read, and leaves out those a call cannot pass.
class RecoverArguments : public ghidra::ActionActiveParam {
    // Makes moves of a half of two registers that were written one at a time (`vmov s0, s17`, `s17` half of `d8`) moves
    // of what was written: Ghidra takes the low half for the source of either.
    static void traceMoves(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        ParamActive *active = call->getActiveInput();
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            PcodeOp *move = call->getOp()->getIn(active->getTrial(i).getSlot())->getDef();
            if (move == nullptr || move->code() != CPUI_COPY) continue;
            Varnode *written = writtenHalf(move->getIn(0));
            if (written != move->getIn(0)) data.opSetInput(move, written, 0);
        }
    }

    // Makes the trial for the low half of a double, all Ghidra passes of one the caller writes whole, one for the pair.
    static void joinDoubles(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        ParamActive *active = call->getActiveInput();
        PcodeOp *op = call->getOp();
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            const Address low = trial.getAddress();
            if (trial.isChecked() || trial.getSize() != 4 || !passesDouble(*call, low)) continue;
            PcodeOp *half = op->getIn(trial.getSlot())->getDef();
            if (half == nullptr || half->code() != CPUI_SUBPIECE || half->getIn(1)->getOffset() != 0) continue;
            Varnode *whole = half->getIn(0);
            if (whole->getSize() != 8 || whole->getAddr() != low || !writtenWhole(whole)) continue;
            trial.setAddress(low, 8);
            data.opSetInput(op, whole, trial.getSlot());
            for (int4 j = 0; j < active->getNumTrials(); ++j) {
                ParamTrial &high = active->getTrial(j);
                if (j == i || high.getAddress() != low + 4) continue;
                high.markNoUse();
                data.opSetInput(op, data.newConstant(high.getSize(), 0), high.getSlot());
            }
        }
    }

    // Joins the halves of a double that the callee is known to read and the caller moves into place one at a time, as
    // code for a processor without instructions for doubles does.
    static void joinHalves(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        if (call->getEntryAddress().isInvalid()) return;
        ParamActive *active = call->getActiveInput();
        PcodeOp *op = call->getOp();
        for (const Address &low : extended(data.getArch()).readsDoubles(call->getEntryAddress())) {
            if (!passesDouble(*call, low)) continue;
            ParamTrial *halves[] = {nullptr, nullptr};
            for (int4 i = 0; i < active->getNumTrials(); ++i) {
                ParamTrial &trial = active->getTrial(i);
                if (trial.getSize() != 4 || trial.isDefinitelyNotUsed()) continue;
                if (trial.getAddress() == low) halves[0] = &trial;
                if (trial.getAddress() == low + 4) halves[1] = &trial;
            }
            if (halves[0] == nullptr || halves[1] == nullptr || !(halves[0]->isActive() || halves[1]->isActive()))
                continue;
            PcodeOp *join = data.newOp(2, op->getAddr());
            data.opSetOpcode(join, CPUI_PIECE);
            Varnode *whole = data.newVarnodeOut(8, low, join);
            data.opSetInput(join, op->getIn(halves[1]->getSlot()), 0);
            data.opSetInput(join, op->getIn(halves[0]->getSlot()), 1);
            data.opInsertBefore(join, op);
            data.opSetInput(op, whole, halves[0]->getSlot());
            data.opSetInput(op, data.newConstant(4, 0), halves[1]->getSlot());
            halves[0]->setAddress(low, 8);
            halves[0]->markActive();
            halves[1]->markNoUse();
        }
    }

    // Gives each half of a double its trial, as the convention has it, for the order of the arguments to be found, and
    // makes them one again after (mergeDoubles). Returns the registers of the low halves.
    static std::vector<ghidra::Address> splitDoubles(const ghidra::FuncCallSpecs *call, ghidra::ParamActive *active) {
        using namespace ghidra;
        std::vector<Address> doubles;
        for (int4 i = 0, count = active->getNumTrials(); i < count; ++i) {
            const Address low = active->getTrial(i).getAddress();
            if (active->getTrial(i).getSize() != 8 || !passesDouble(*call, low)) continue;
            doubles.push_back(low);
            const bool isActive = active->getTrial(i).isActive();
            active->getTrial(i).setAddress(low, 4);
            int4 high = 0;
            while (high < active->getNumTrials() && active->getTrial(high).getAddress() != low + 4) ++high;
            if (high == active->getNumTrials()) active->registerTrial(low + 4, 4);
            else active->getTrial(high) = ParamTrial(low + 4, 4, active->getTrial(high).getSlot());  // Judged anew
            if (isActive) active->getTrial(high).markActive();
            else active->getTrial(high).markInactive();
        }
        return doubles;
    }

    static void mergeDoubles(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call, std::vector<ghidra::Address> doubles,
                             const std::vector<ghidra::Address> &seen, ghidra::ParamActive *active) {
        using namespace ghidra;
        dropGaps(doubles, seen, active);
        for (ghidra::int4 i = 0; i < active->getNumTrials(); ++i) {
            ghidra::ParamTrial &trial = active->getTrial(i);
            // One made of two that Ghidra filled in is what the caller left there. Naming the register now would come
            // too late for the calls before.
            Varnode *half = trial.isUnref() ? nullptr : call->getOp()->getIn(trial.getSlot());
            if (trial.isUsed() && trial.getSize() == 8 && half != nullptr && half->getSize() == 4) {
                PcodeOp *widen = data.newOp(1, call->getOp()->getAddr());
                data.opSetOpcode(widen, CPUI_INT_ZEXT);
                data.newUniqueOut(8, widen);
                data.opSetInput(widen, half, 0);
                data.opInsertBefore(widen, call->getOp());
                data.opSetInput(call->getOp(), widen->getOut(), trial.getSlot());
            }
            for (const ghidra::Address &low : doubles) {
                if (trial.getAddress() == low) trial.setAddress(low, 8);
                else if (trial.getAddress() == low + 4) trial.markNoUse();
            }
        }
    }

    // Decides on the trials of registers the callee is known to read as parameters, where that knowledge does.
    static void checkConsumed(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        PcodeOp *op = call->getOp();
        if (op->isDead() || call->isInputLocked() || call->isDotdotdot() || call->getEntryAddress().isInvalid()) return;
        const std::vector<ConsumedArgument> *consumed = arch.consumedArguments(op->getAddr());
        if (consumed == nullptr) return;
        ParamActive *active = call->getActiveInput();
        AncestorRealistic ancestors;
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            if (trial.isChecked()) continue;
            auto argument = std::find_if(consumed->begin(), consumed->end(), [&](const ConsumedArgument &known) {
                return known.reads && known.storage.getAddr() == trial.getAddress()
                    && int4(known.storage.size) == trial.getSize();
            });
            if (argument == consumed->end()) continue;
            const Varnode *value = op->getIn(trial.getSlot());
            if (value->getSpace()->getType() == IPTR_SPACEBASE) continue;
            if (ancestors.execute(op, trial.getSlot(), &trial, true)) {
                // A value the callee reads whichever way it runs is an argument whatever else the caller does with it,
                // unless it is what an earlier call left in a register that is not its result.
                if (!argument->always
                    || (trial.isIndCreateFormed() && !arch.isResultRegister(trial.getAddress(), trial.getSize())))
                    continue;
                trial.markActive();
                if (trial.hasCondExeEffect()) active->markNeedsFinalCheck();
            } else if (value->isInput() && !value->isUnaffected()) {
                trial.markActive();  // The caller passes its own parameter on in place, as the callee reads it
            }
        }
    }

    static bool isFixed(const ghidra::FuncCallSpecs *call, const ghidra::ParamTrial &trial) {
        for (ghidra::int4 i = 0; i < call->numParams(); ++i) {
            const ghidra::ProtoParameter *param = call->getParam(i);
            if (param->getAddress() == trial.getAddress() && param->getSize() == trial.getSize()) return true;
        }
        return false;
    }

    // Records the argument register that holds the address an indirect call goes to. Ghidra starts over once it knows
    // the function called, and the address then looks like something the caller put there for it.
    static void recordCallRegister(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) {
        using namespace ghidra;
        const PcodeOp *op = call->getOp();
        if (op->isDead() || op->code() != CPUI_CALLIND) return;
        const Varnode *target = op->getIn(0);
        // The bit that names an instruction set masked off
        while (target->isWritten() && (target->getDef()->code() == CPUI_COPY
               || (target->getDef()->code() == CPUI_INT_AND && target->getDef()->getIn(1)->isConstant()))
               && target->getSpace()->getType() == IPTR_INTERNAL)
            target = target->getDef()->getIn(0);
        ParamActive *active = call->getActiveInput();
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            const ParamTrial &trial = active->getTrial(i);
            if (trial.isDefinitelyNotUsed() || op->getIn(trial.getSlot()) != target
                || trial.getAddress().getSpace()->getType() == IPTR_SPACEBASE) continue;
            static_cast<ExtendedArchitecture *>(data.getArch())
                ->callRegisters[data.getAddress()][op->getAddr()] = trial.getAddress();
        }
    }

    // Whether the function called is known to read the register at `address` as a parameter.
    static bool readsRegister(const std::vector<ConsumedArgument> *consumed, const ghidra::Address &address) {
        return consumed != nullptr && std::any_of(consumed->begin(), consumed->end(), [&](const ConsumedArgument &known) {
            return known.reads && known.storage.getAddr() == address;
        });
    }

    // Leaves out what an argument register holds only for a call to be made: the address of the function called, and
    // the global pointer. MIPS16e code loads both into any register (`lw $a1, 48($sp); jalr $a1`), and keeps the
    // pointer where an argument on the stack would be. A register that the function called is known to read keeps its
    // argument.
    static void dropCallRegister(ghidra::Funcdata &data, const ghidra::FuncCallSpecs *call,
                                 ghidra::ParamActive *active) {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        const PcodeOp *op = call->getOp();
        if (call->isInputLocked() && !call->isDotdotdot()) return;
        const Address *target = arch.callRegister(data.getAddress(), op->getAddr());
        const bool hasPointer = arch.globalPointerRegister.space != nullptr;
        if (target == nullptr && !hasPointer) return;
        const std::vector<ConsumedArgument> *consumed = arch.consumedArguments(op->getAddr());
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            if (!trial.isActive() || (call->isInputLocked() && isFixed(call, trial))) continue;
            if (!(target != nullptr && trial.getAddress() == *target)
                && !(hasPointer && mayBeGlobalPointer(op->getIn(trial.getSlot()), arch.globalPointer))) continue;
            if (!readsRegister(consumed, trial.getAddress())) trial.markInactive();
        }
    }

    // Whether `value`, on the stack, is on every path what an instruction of registerSaves stored there.
    static bool onlySaved(const ExtendedArchitecture &arch, const ghidra::Varnode *value) {
        using namespace ghidra;
        std::set<const Varnode *> visited{value};
        std::vector<const Varnode *> pending{value};
        while (!pending.empty()) {
            const Varnode *current = pending.back();
            pending.pop_back();
            if (!current->isWritten()) return false;
            const PcodeOp *def = current->getDef();
            if (def->code() == CPUI_COPY && arch.registerSaves.count(def->getAddr()) != 0) continue;
            int4 count = 0;
            if (def->code() == CPUI_MULTIEQUAL) count = def->numInput();
            else if (def->code() == CPUI_INDIRECT && !def->isIndirectCreation()) count = 1;
            if (count == 0) return false;
            for (int4 i = 0; i < count; ++i)
                if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
        }
        return true;
    }

    // Whether `value`, in a register, is what an instruction of registerRestores took back from where one of
    // registerSaves left it.
    static bool onlyRestored(const ExtendedArchitecture &arch, const ghidra::Varnode *value) {
        const ghidra::PcodeOp *def = value->getDef();
        return def != nullptr && def->code() == ghidra::CPUI_COPY && arch.registerRestores.count(def->getAddr()) != 0
            && onlySaved(arch, def->getIn(0));
    }

    // Leaves out registers the caller only saved. They lie at the bottom of its frame, where a call with more arguments
    // than registers has the next one, or are back in place where it ends with a jump. With one of them, Ghidra also
    // fills every argument register before it that the call leaves unset.
    static void dropSavedRegisters(const ExtendedArchitecture &arch, const ghidra::FuncCallSpecs *call,
                                   ghidra::ParamActive *active) {
        using namespace ghidra;
        if (arch.registerSaves.empty() || (call->isInputLocked() && !call->isDotdotdot())) return;
        const std::vector<ConsumedArgument> *consumed = arch.consumedArguments(call->getOp()->getAddr());
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            if (!trial.isActive()) continue;
            const Varnode *value = call->getOp()->getIn(trial.getSlot());
            if (trial.getAddress().getSpace()->getType() != IPTR_SPACEBASE
                    ? onlyRestored(arch, value) && !readsRegister(consumed, trial.getAddress())
                    : onlySaved(arch, value) && !arch.readsStackArgument(*call, trial))
                trial.markInactive();
        }
    }

    // Derives the inputs of a call whose last argument register holds a format string, where what it asks for is on the
    // stack: the model takes nothing there while registers are left. Each has a slot of 8 bytes.
    static bool deriveFormatInputs(const ExtendedArchitecture &arch, const ghidra::FuncCallSpecs *call,
                                   ghidra::ParamActive *active) {
        using namespace ghidra;
        if (arch.formatRegisters.empty() || (call->isInputLocked() && !call->isDotdotdot())) return false;
        const auto onStack = [](const ParamTrial &trial) {
            return trial.getAddress().getSpace()->getType() == IPTR_SPACEBASE;
        };
        // Its place among the registers; -1 for a float or stack one.
        const auto place = [&](const ParamTrial &trial) {
            const auto &registers = arch.formatRegisters;
            const auto found = std::find_if(registers.begin(), registers.end(), [&](const VarnodeData &item) {
                return item.getAddr() == trial.getAddress();
            });
            return found == registers.end() ? -1 : int4(found - registers.begin());
        };
        const std::vector<Address> seen = activeTrials(active);
        const auto wasSeen = [&](const ParamTrial &trial) {
            return std::find(seen.begin(), seen.end(), trial.getAddress()) != seen.end();
        };
        int4 last = -1;
        const Varnode *format = nullptr;
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            const ParamTrial &trial = active->getTrial(i);
            if (place(trial) <= last || !(call->isInputLocked() ? isFixed(call, trial) : trial.isActive())) continue;
            last = place(trial);
            format = call->getOp()->getIn(trial.getSlot());
        }
        // Behind the last register the model takes what is on the stack itself.
        if (format == nullptr || last + 1 == int4(arch.formatRegisters.size())) return false;
        std::vector<FormatArgument> asked;
        if (!arch.formatArguments(*call, format, asked)) return false;
        deriveInputMap(*call, *active);  // Sorts them: the stack in order
        uintb next = 0;
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            if (!onStack(trial)) {
                // Registers after the format, which were filled in for what is on the stack
                if (trial.isUsed() && place(trial) > last) trial.markNoUse();
                continue;
            }
            const uintb offset = trial.getAddress().getOffset();
            if (wasSeen(trial) && offset == next && offset < 8 * asked.size()) {
                trial.markUsed();
                next = (offset + uintb(trial.getSize()) + 7) & ~uintb(7);
                // An `int` is stored with whatever the rest of its register holds.
                if (trial.getSize() == 8 && asked[size_t(offset / 8)].size == 4) trial.setAddress(trial.getAddress(), 4);
            } else {
                trial.markNoUse();
            }
        }
        return true;
    }

    // Derives the inputs of a call with a format string where it says which slots hold what it asks for
    // (ArgumentSlots). The model takes the register that a double passes over for an argument, or nothing after it. A
    // call that lacks one of them is left to the model, and so is what an unlocked one has behind the last.
    static bool deriveSlotInputs(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call, ghidra::ParamActive *active) {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        const auto &slots = arch.argumentSlots;
        const bool locked = call->isInputLocked();
        if (slots.stack == nullptr || (locked && (!call->isDotdotdot() || call->numParams() == 0))) return false;
        PcodeOp *op = call->getOp();
        const int4 inRegisters = int4(slots.registers.size());
        const bool byKind = !slots.floats.empty();
        if (byKind && !locked) return false;
        const auto place = [&](int4 slot) {
            return slot < inRegisters ? slots.registers[size_t(slot)].getAddr()
                                      : Address(slots.stack, slots.stackStart + uintb(slots.size) * uintb(slot - inRegisters));
        };
        // The slot an address is in; -1 for a float register. A big-endian register has a small value at its end.
        const auto slotOf = [&](const Address &address) {
            for (int4 slot = 0; slot < inRegisters; ++slot) {
                const Address start = place(slot);
                if (address.getSpace() == start.getSpace() && address.getOffset() >= start.getOffset()
                    && address.getOffset() - start.getOffset() < uintb(slots.size)) return slot;
            }
            if (address.getSpace() != slots.stack || address.getOffset() < slots.stackStart) return int4(-1);
            return inRegisters + int4((address.getOffset() - slots.stackStart) / uintb(slots.size));
        };
        const auto trialAt = [&](const Address &address) -> ParamTrial * {
            for (int4 i = 0; i < active->getNumTrials(); ++i) {
                ParamTrial &trial = active->getTrial(i);
                if (trial.getAddress() == address && !trial.isUnref()
                    && (locked ? !trial.isDefinitelyNotUsed() : trial.isActive())) return &trial;
            }
            return nullptr;
        };
        int4 format = -1;
        std::vector<FormatArgument> asked;
        const int4 first = locked ? slotOf(call->getParam(call->numParams() - 1)->getAddress()) : 0;
        if (first < 0) return false;
        for (int4 slot = first; format < 0 && slot < (locked ? first + 1 : inRegisters); ++slot) {
            const ParamTrial *trial = trialAt(place(slot));
            asked.clear();
            if (trial != nullptr && arch.formatArguments(*call, op->getIn(trial->getSlot()), asked)) format = slot;
        }
        if (format < 0 || (!locked && asked.empty()) || (byKind && format >= inRegisters)) return false;
        std::vector<Address> arguments, pairs;
        int4 next = 0;
        // Finds the argument for each value asked for. Code for a processor without float registers passes floats as it
        // does integers of their size.
        const auto placeAll = [&](bool floatRegisters) {
            arguments.clear();
            pairs.clear();
            next = format + 1;
            int4 nextFloat = 0, nextStack = inRegisters;
            for (const FormatArgument &argument : asked) {
                const int4 size = argument.size;
                if (size != 4 && size != 8) return false;
                if (byKind) {
                    const bool isFloat = argument.isFloat && floatRegisters;
                    const int4 width = size > slots.size ? 2 : 1;
                    Address at;
                    if (isFloat && nextFloat < int4(slots.floats.size())) {
                        at = slots.floats[size_t(nextFloat++)].getAddr();
                    } else {
                        // Two slots are an even pair, and once one is on the stack so is all that follows.
                        if (!isFloat && width == 2) next += next % 2;
                        const bool fits = !isFloat && next + width <= inRegisters;
                        if (!isFloat && !fits) next = inRegisters;
                        if (!fits && width == 2) nextStack += (nextStack - inRegisters) % 2;
                        int4 &from = fits ? next : nextStack;
                        at = place(from);
                        from += width;
                    }
                    const ParamTrial *trial = trialAt(at);
                    if (trial == nullptr || trial->getSize() > 8) return false;
                    arguments.push_back(at);
                    if (width == 2 && trial->getSize() != 8) {
                        const ParamTrial *second = slotOf(at) < 0 ? nullptr : trialAt(place(slotOf(at) + 1));
                        if (trial->getSize() != 4 || second == nullptr || second->getSize() != 4) return false;
                        pairs.push_back(at);
                    }
                    continue;
                }
                if (size == 8 && slots.aligned) next += next % 2;
                const ParamTrial *trial = trialAt(place(next));
                if (trial == nullptr || trial->getSize() > std::max(size, slots.size)) return false;
                arguments.push_back(place(next));
                if (size == 8 && trial->getSize() != 8) {
                    const ParamTrial *second = trialAt(place(next + 1));
                    if (trial->getSize() != 4 || second == nullptr || second->getSize() != 4) return false;
                    pairs.push_back(place(next));
                }
                next += slots.size == 8 ? 1 : size / 4;
            }
            return true;
        };
        if (!placeAll(true) && (!byKind || slots.size != 4 || !placeAll(false))) return false;
        const std::vector<Address> seen = activeTrials(active);
        const auto contains = [](const std::vector<Address> &list, const Address &address) {
            return std::find(list.begin(), list.end(), address) != list.end();
        };
        // It may take a float before the format string, and then is no variadic function.
        if (!locked && std::any_of(seen.begin(), seen.end(), [&](const Address &at) { return slotOf(at) < 0; }))
            return false;
        deriveInputMap(*call, *active);  // Sorts them
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            ParamTrial &trial = active->getTrial(i);
            const int4 slot = slotOf(trial.getAddress());
            if (slot >= 0 && slot <= format) continue;
            const auto found = std::find(arguments.begin(), arguments.end(), trial.getAddress());
            if (found != arguments.end()) {
                trial.markUsed();
                // Listed as the format string has them, not by kind
                if (byKind) trial.setFixedPosition(call->numParams() + int4(found - arguments.begin()));
            }
            else if (locked || slot < next || !contains(seen, trial.getAddress())) trial.markNoUse();
        }
        for (const Address &low : pairs) {
            ParamTrial *halves[] = {nullptr, nullptr};
            const Address high = place(slotOf(low) + 1);
            for (int4 i = 0; i < active->getNumTrials(); ++i) {
                if (active->getTrial(i).getAddress() == low) halves[0] = &active->getTrial(i);
                if (active->getTrial(i).getAddress() == high) halves[1] = &active->getTrial(i);
            }
            const int4 most = low.isBigEndian() ? 0 : 1;
            PcodeOp *join = data.newOp(2, op->getAddr());
            data.opSetOpcode(join, CPUI_PIECE);
            data.newUniqueOut(8, join);
            data.opSetInput(join, op->getIn(halves[most]->getSlot()), 0);
            data.opSetInput(join, op->getIn(halves[1 - most]->getSlot()), 1);
            data.opInsertBefore(join, op);
            data.opSetInput(op, join->getOut(), halves[0]->getSlot());
            data.opSetInput(op, data.newConstant(4, 0), halves[1]->getSlot());
            halves[0]->setAddress(low, 8);
        }
        return true;
    }

    // Derives the inputs from the trials as the model does. A callee that takes only so many arguments after its fixed
    // ones (optionalArguments) then keeps no more, none that is a float, and none at all where the first was filled in
    // for the sake of a later one. An unlocked call keeps the arguments on the stack up to the first one
    // allowsStackArgument refuses.
    static void deriveInputs(const ExtendedArchitecture &arch, const ghidra::FuncCallSpecs *call,
                             ghidra::ParamActive *active) {
        using namespace ghidra;
        if (deriveFormatInputs(arch, call, active)) return;
        int4 most = call->isDotdotdot() && call->isInputLocked() ? arch.optionalArguments(*call, *active) : -1;
        const std::vector<Address> seen = activeTrials(active);
        deriveInputMap(*call, *active);
        if (most < 0 && call->isInputLocked()) return;
        bool refused = false;
        int4 count = 0;
        for (int4 i = 0; i < active->getNumTrials(); ++i) {  // Sorted by the model: the stack in order
            ParamTrial &trial = active->getTrial(i);
            if (!trial.isUsed()) continue;
            if (most < 0) {
                if (trial.getAddress().getSpace()->getType() != IPTR_SPACEBASE) continue;
                refused = refused || !arch.allowsStackArgument(*call, trial);
                if (refused) trial.markNoUse();
                continue;
            }
            if (isFixed(call, trial)) continue;
            if (trial.getEntry() == nullptr || trial.getEntry()->getType() != TYPECLASS_FLOAT) {
                if (count < most && std::find(seen.begin(), seen.end(), trial.getAddress()) != seen.end()) {
                    count += 1;
                    continue;
                }
                count = most;  // Nothing after one left out
            }
            trial.markNoUse();
        }
    }

protected:
    void checkArguments(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call, ghidra::AliasChecker &aliases) override {
        recordCallRegister(data, call);
        traceMoves(data, call);
        joinDoubles(data, call);
        checkConsumed(data, call);
        ActionActiveParam::checkArguments(data, call, aliases);
    }
    void deriveArguments(ghidra::Funcdata &data, ghidra::FuncCallSpecs *call) override {
        ghidra::ParamActive *active = call->getActiveInput();
        dropCallRegister(data, call, active);
        dropSavedRegisters(extended(data.getArch()), call, active);
        if (deriveSlotInputs(data, call, active)) return;
        joinHalves(data, call);
        const std::vector<ghidra::Address> doubles = splitDoubles(call, active);
        const std::vector<ghidra::Address> seen = activeTrials(active);
        deriveInputs(extended(data.getArch()), call, active);
        mergeDoubles(data, call, doubles, seen, active);
    }

public:
    explicit RecoverArguments(const std::string &group) : ActionActiveParam(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new RecoverArguments(getGroup()) : nullptr;
    }
};

// Has Ghidra find the function's parameters in rampage's order, those in float registers as floats, and doubles in
// float registers as well: each is an input that it finds no place for in the hard-float ARM conventions, which list
// the registers of its halves.
class RecoverParameters : public ghidra::ActionInputPrototype {
    // Whether `op` reads half of a double; `reads` gets the operations that do, with the half they read.
    static bool readsHalf(ghidra::PcodeOp *op, std::vector<std::pair<ghidra::PcodeOp *, ghidra::int4>> &reads) {
        using namespace ghidra;
        if (op->code() == CPUI_SUBPIECE && op->getOut()->getSize() == 4 && op->getIn(1)->getOffset() % 4 == 0) {
            reads.emplace_back(op, int4(op->getIn(1)->getOffset()));
            return true;
        }
        // The high one, before it is cut to size
        const Varnode *out = op->getOut();
        if (op->code() != CPUI_INT_RIGHT || !op->getIn(1)->isConstant() || op->getIn(1)->getOffset() != 32)
            return false;
        for (auto iter = out->beginDescend(); iter != out->endDescend(); ++iter) {
            PcodeOp *cut = *iter;
            if (cut->code() != CPUI_SUBPIECE || cut->getOut()->getSize() != 4 || cut->getIn(1)->getOffset() != 0)
                return false;
            reads.emplace_back(cut, 4);
        }
        return true;
    }

    // Makes two float registers that the function was entered with, and never reads as one (readsDoubles), two inputs:
    // what it writes there later as a double makes Ghidra take them for one.
    static void splitHalves(ghidra::Funcdata &data) {
        using namespace ghidra;
        const std::vector<Address> doubles = extended(data.getArch()).readsDoubles(data.getAddress());
        using Reads = std::vector<std::pair<PcodeOp *, int4>>;
        std::vector<std::pair<Varnode *, Reads>> pairs;
        for (auto iter = data.beginDef(Varnode::input); iter != data.endDef(Varnode::input); ++iter) {
            Varnode *input = *iter;
            if (input->getSize() != 8 || !passesDouble(data.getFuncProto(), input->getAddr())
                || std::find(doubles.begin(), doubles.end(), input->getAddr()) != doubles.end()) continue;
            Reads reads;
            if (!input->hasNoDescend() && std::all_of(input->beginDescend(), input->endDescend(),
                                                      [&](PcodeOp *op) { return readsHalf(op, reads); }))
                pairs.emplace_back(input, reads);
        }
        for (const auto &pair : pairs) {
            const Address low = pair.first->getAddr();
            const std::vector<PcodeOp *> uses(pair.first->beginDescend(), pair.first->endDescend());
            for (const auto &read : pair.second) data.opUnsetInput(read.first, 0);
            for (PcodeOp *use : uses)
                if (use->code() == CPUI_INT_RIGHT) data.opDestroy(use);
            data.deleteVarnode(pair.first);
            for (const auto &read : pair.second) {
                Varnode *input = data.findVarnodeInput(4, low + read.second);
                if (input == nullptr) input = data.setInputVarnode(data.newVarnode(4, low + read.second));
                input->updateType(read.first->getOut()->getType());
                data.opRemoveInput(read.first, 1);
                data.opSetOpcode(read.first, CPUI_COPY);
                data.opSetInput(read.first, input, 0);
            }
        }
    }

    static bool isDouble(const ghidra::FuncProto &proto, const ghidra::Varnode *input) {
        return input->getSize() == 8 && passesDouble(proto, input->getAddr()) && !input->hasNoDescend();
    }

    // Types what is in float registers and has no type as floats, read or not: one that the function ignores keeps the
    // later ones in place.
    static void typeFloats(ghidra::Funcdata &data) {
        using namespace ghidra;
        FuncProto &proto = data.getFuncProto();
        std::vector<ParameterPieces> pieces;
        bool isMethod = false, changed = false;
        for (int4 i = 0; i < proto.numParams(); ++i) {
            const ProtoParameter *parameter = proto.getParam(i);
            ParameterPieces piece;
            piece.addr = parameter->getAddress();
            piece.type = parameter->getType();
            piece.flags = 0;
            const int4 size = parameter->getSize();
            if (piece.type->getMetatype() == TYPE_UNKNOWN
                && (isFloatRegisterInput(proto, piece.addr, size) || (size == 8 && passesDouble(proto, piece.addr)))) {
                piece.type = data.getArch()->types->getBase(size, TYPE_FLOAT);
                changed = true;
            }
            isMethod = isMethod || parameter->isThisPointer();
            pieces.push_back(piece);
        }
        if (!changed) return;
        proto.clearUnlockedInput();
        for (size_t i = 0; i < pieces.size(); ++i) proto.setParam(int4(i), "", pieces[i]);
        if (isMethod) proto.getParam(0)->setThisPointer(true);
    }

protected:
    // Each double is two trials with the same input here, one for each half, as the convention has it.
    void deriveParameters(ghidra::Funcdata &data, ghidra::ParamActive *active,
                          std::vector<ghidra::Varnode *> &inputs) override {
        using namespace ghidra;
        const FuncProto &proto = data.getFuncProto();
        std::vector<Address> doubles;
        for (auto iter = data.beginDef(Varnode::input); iter != data.endDef(Varnode::input); ++iter) {
            if (!isDouble(proto, *iter)) continue;
            const Address low = (*iter)->getAddr();
            const int4 known = active->whichTrial(low, 8);
            if (known >= 0) active->getTrial(known).markNoUse();
            for (int4 offset : {0, 4}) {
                active->registerTrial(low + offset, 4);
                active->getTrial(active->getNumTrials() - 1).markActive();
                inputs.push_back(*iter);
            }
            doubles.push_back(low);
        }
        const std::vector<Address> seen = activeTrials(active);
        deriveInputMap(proto, *active);
        dropGaps(doubles, seen, active);
    }

public:
    explicit RecoverParameters(const std::string &group) : ActionInputPrototype(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new RecoverParameters(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        if (data.getFuncProto().isInputLocked()) return ActionInputPrototype::apply(data);
        splitHalves(data);
        const ghidra::int4 result = ActionInputPrototype::apply(data);
        if (data.isHighOn()) typeFloats(data);
        return result;
    }
};

// Names the register that callers read the function's result from where no instruction of the function does: what a
// call left there, or the function was entered with. Ghidra looks for a result only in registers the function names.
// Names those of a double parameter that the function reads by halves, too (`vmov r0, r1, d0`), so that they are one.
// Extends narrow parameters only as far as the caller does.
class NameRegisters : public ghidra::ActionPrototypeTypes {
    // Copies `size` bytes at `address` to themselves before `op`.
    static void name(ghidra::Funcdata &data, const ghidra::Address &address, ghidra::int4 size, ghidra::PcodeOp *op) {
        ghidra::PcodeOp *copy = data.newOp(1, op->getAddr());
        data.opSetOpcode(copy, ghidra::CPUI_COPY);
        data.newVarnodeOut(size, address, copy);
        data.opSetInput(copy, data.newVarnode(size, address), 0);
        data.opInsertBefore(copy, op);
    }

    // Ghidra has the parameters of a locked prototype extended to the whole register at the function's start.
    static void narrowExtensions(ghidra::Funcdata &data, ghidra::int4 width) {
        using namespace ghidra;
        const FuncProto &proto = data.getFuncProto();
        if (width == 0 || !proto.isInputLocked()) return;
        for (int4 i = 0; i < proto.numParams(); ++i) {
            const ProtoParameter *parameter = proto.getParam(i);
            const Varnode *input = data.findVarnodeInput(parameter->getSize(), parameter->getAddress());
            PcodeOp *extension = input == nullptr ? nullptr : input->loneDescend();
            if (extension == nullptr || (extension->code() != CPUI_INT_SEXT && extension->code() != CPUI_INT_ZEXT)
                || extension->getOut()->getSize() <= width) continue;
            if (parameter->getSize() >= width) {
                data.opDestroy(extension);
                continue;
            }
            Varnode *whole = extension->getOut();
            const Address container = whole->getAddr();
            data.opUnsetOutput(extension);
            data.deleteVarnode(whole);
            data.newVarnodeOut(width, container, extension);
        }
    }

public:
    explicit NameRegisters(const std::string &group) : ActionPrototypeTypes(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new NameRegisters(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        const int4 result = ActionPrototypeTypes::apply(data);
        narrowExtensions(data, extended(data.getArch()).extendedArgumentBytes());
        const BlockGraph &blocks = data.getBasicBlocks();
        auto *start = blocks.getSize() == 0 ? nullptr : static_cast<BlockBasic *>(blocks.getStartBlock());
        if (start != nullptr && start->beginOp() != start->endOp() && !data.getFuncProto().isInputLocked())
            for (const Address &low : extended(data.getArch()).readsDoubles(data.getAddress()))
                if (passesDouble(data.getFuncProto(), low)) name(data, low, 8, *start->beginOp());
        if (data.getFuncProto().isOutputLocked()) return result;
        for (const VarnodeData &storage : extended(data.getArch()).callersResults(data.getAddress())) {
            const bool named = std::any_of(data.beginLoc(storage.space), data.endLoc(storage.space), [&](const Varnode *vn) {
                return vn->getOffset() < storage.offset + storage.size && storage.offset < vn->getOffset() + vn->getSize();
            });
            if (named) continue;
            for (auto iter = data.beginOp(CPUI_RETURN); iter != data.endOp(CPUI_RETURN); ++iter) {
                PcodeOp *ret = *iter;
                if (ret->isDead() || ret->getHaltType() != 0) continue;
                name(data, storage.getAddr(), int4(storage.size), ret);
            }
        }
        return result;
    }
};

// Takes a double a hard-float call returns as a whole. Where the caller reads both registers as one, Ghidra looks for
// the result in the first alone, and the second is something else the call left there. What nothing reads is gone by
// now.
class RecoverCallResults : public ghidra::ActionActiveReturn {
public:
    explicit RecoverCallResults(const std::string &group) : ActionActiveReturn(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new RecoverCallResults(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        for (int4 i = 0; i < data.numCalls(); ++i) {
            FuncCallSpecs *call = data.getCallSpecs(i);
            if (!call->isOutputActive()) continue;
            ParamActive *active = call->getActiveOutput();
            // More float registers than two hold several doubles, which no one value is.
            const Varnode *low = nullptr, *high = nullptr;
            int4 floats = 0;
            for (const PcodeOp *op = call->getOp()->previousOp(); op != nullptr && op->code() == CPUI_INDIRECT;
                 op = op->previousOp()) {
                const Varnode *left = op->getOut();
                if (!op->isIndirectCreation() || !isFloatRegisterInput(*call, left->getAddr(), left->getSize()))
                    continue;
                floats += 1;
                if (low == nullptr || left->getAddr() < low->getAddr()) std::swap(low, left);
                if (left != nullptr && left != low) high = left;
            }
            if (floats != 2 || low->getSize() != 4 || high->getSize() != 4 || low->getAddr().isBigEndian()
                || high->getAddr() != low->getAddr() + 4 || !startsDouble(call, low->getAddr())
                || active->whichTrial(low->getAddr(), 4) < 0 || active->whichTrial(high->getAddr(), 4) >= 0) continue;
            active->registerTrial(high->getAddr(), 4);
        }
        return ActionActiveReturn::apply(data);
    }

private:
    // Whether the convention returns the low half of a double in the register at `low`, its first float one.
    static bool startsDouble(const ghidra::FuncCallSpecs *call, const ghidra::Address &low) {
        return call->possibleOutputParam(low, 4) && call->possibleOutputParam(low + 4, 4)
            && !isFloatRegisterInput(*call, low - 4, 4);
    }
};

// Types what a hard-float function returns in a float register and nothing else types as a float of its size, as
// CallOperation does for what a call passes in one.
class ReturnOperation : public ghidra::TypeOpReturn {
public:
    explicit ReturnOperation(ghidra::TypeFactory *types) : TypeOpReturn(types) {}

    ghidra::Datatype *getInputLocal(const ghidra::PcodeOp *op, ghidra::int4 slot) const override {
        using namespace ghidra;
        Datatype *type = TypeOpReturn::getInputLocal(op, slot);
        if (slot != 1 || type->getMetatype() != TYPE_UNKNOWN || op->getParent() == nullptr) return type;
        const Funcdata *function = op->getParent()->getFuncdata();
        const int4 size = op->getIn(slot)->getSize();
        if (function->getFuncProto().isOutputLocked() || (size != 4 && size != 8)
            || extended(tlst->getArch()).floatResults.count(function->getAddress()) == 0) return type;
        return tlst->getBase(size, TYPE_FLOAT);
    }
};

// Keeps results that Ghidra's own reading of the function would not take for one, and drops those no caller takes.
class RecoverResult : public ghidra::ActionReturnRecovery {
    // A scalar in one processor register, as far as a call's specification says.
    static bool isScalar(const ghidra::Datatype *type) {
        switch (type->getMetatype()) {
        case ghidra::TYPE_PTR:
        case ghidra::TYPE_INT:
        case ghidra::TYPE_UINT:
        case ghidra::TYPE_BOOL:
        case ghidra::TYPE_FLOAT: return true;
        default: return false;
        }
    }

    // Adjacent register writes (for example POP RCX beside a CALL's RAX result) can leave temporary PIECE/SUBPIECE
    // heritage plumbing. Give ordinary SSA simplification one pass before judging a known scalar call output; only the
    // later COPY/CAST proof can make its return trial active.
    static bool returnsKnownCall(const ghidra::Funcdata &data) {
        using namespace ghidra;
        if (data.numCalls() > 256) return false;
        for (int4 i = 0; i < data.numCalls(); ++i) {
            const FuncCallSpecs *call = data.getCallSpecs(i);
            const PcodeOp *op = call->getOp();
            if (op == nullptr || op->code() != CPUI_CALL) continue;
            const ProtoParameter *output = call->getOutput();
            const Address &address = output->getAddress();
            const Datatype *type = call->isOutputLocked() ? output->getType()
                : op->getOut() == nullptr                 ? nullptr
                                                          : inferenceHint(data, op->getOut());
            if (type != nullptr && isScalar(type) && type->getSize() == output->getSize() && !call->isNoReturn()
                && !call->isDotdotdot() && !call->hasInputErrors() && !call->hasOutputErrors()
                && !output->isHiddenReturn() && !output->isIndirectStorage() && !address.isInvalid()
                && address.getSpace()->getType() == IPTR_PROCESSOR
                && !data.getArch()->translate
                        ->getRegisterName(address.getSpace(), address.getOffset(), output->getSize()).empty())
                return true;
        }
        return false;
    }

    // Recognizes only a same-width CALL -> COPY/CAST -> normal RETURN value shared by all returns.
    static bool returnsCall(const ghidra::Funcdata &data, const ghidra::PcodeOp *ret, ghidra::int4 slot) {
        using namespace ghidra;
        if (slot < 1 || slot >= ret->numInput()) return false;
        const Varnode *root = ret->getIn(slot);
        const int4 width = root->getSize();
        // The value `vn` is a copy of, one step back.
        auto source = [width](const Varnode *vn) -> const Varnode * {
            const PcodeOp *def = vn->getDef();
            if (def == nullptr || (def->code() != CPUI_COPY && def->code() != CPUI_CAST) || def->numInput() != 1
                || vn->getSize() != width || def->getIn(0)->getSize() != width) return nullptr;
            return def->getIn(0);
        };
        int4 depth = 0;
        while (root->isWritten() && (root->getDef()->code() == CPUI_COPY || root->getDef()->code() == CPUI_CAST)) {
            root = source(root);
            if (++depth > 16 || root == nullptr) return false;
        }
        if (!root->isWritten() || root->getDef()->code() != CPUI_CALL || root->isProtoPartial()
            || root->getAddr().isInvalid() || root->getSpace()->getType() != IPTR_PROCESSOR
            || data.getArch()->translate->getRegisterName(root->getSpace(), root->getOffset(), width).empty())
            return false;
        const FuncCallSpecs *call = data.getCallSpecs(root->getDef());
        if (call == nullptr || call->isNoReturn() || call->isDotdotdot() || call->hasInputErrors()
            || call->hasOutputErrors() || call->numParams() > 256 || call->getOutput()->isIndirectStorage()
            || call->getOutput()->isHiddenReturn()) return false;
        for (int4 i = 0; i < call->numParams(); ++i)
            if (call->getParam(i)->isHiddenReturn() || call->getParam(i)->isIndirectStorage()) return false;
        const Datatype *type = call->isOutputLocked() ? call->getOutputType() : inferenceHint(data, root);
        if (type == nullptr || type->getSize() != width || !isScalar(type)) return false;
        int4 visited = 0;
        for (auto iter = data.beginOp(CPUI_RETURN); iter != data.endOp(CPUI_RETURN); ++iter) {
            const PcodeOp *op = *iter;
            if (++visited > 256) return false;
            if (op->isDead() || op->getHaltType() != 0) continue;
            if (slot >= op->numInput()) return false;
            depth = 0;
            for (const Varnode *value = op->getIn(slot); value != root;) {
                value = source(value);
                if (++depth > 16 || value == nullptr) return false;
            }
        }
        return true;
    }

    // Whether `ret` returns what the function its instruction jumps to (a tail call) returns in `trial`.
    static bool returnsJumpResult(const ghidra::Funcdata &data, const ghidra::PcodeOp *ret,
                                  const ghidra::ParamTrial &trial) {
        using namespace ghidra;
        for (const PcodeOp *op = ret->previousOp(); op != nullptr && op->getAddr() == ret->getAddr();
             op = op->previousOp()) {
            if (op->code() != CPUI_CALL) continue;
            const FuncCallSpecs *call = data.getCallSpecs(op);
            if (call == nullptr) return false;
            const VarnodeData *result = extended(data.getArch()).jumpResult(data.getAddress(), call->getEntryAddress());
            const Address &loc = trial.getAddress();
            return result != nullptr && result->space == loc.getSpace() && loc.getOffset() <= result->offset
                && result->offset + result->size <= loc.getOffset() + trial.getSize();
        }
        return false;
    }

    // Whether the function reads, as it was entered with it, the register that passes nothing but the address of a
    // structure to return (AArch64 `x8`).
    static bool returnsThroughPointer(const ghidra::Funcdata &data) {
        using namespace ghidra;
        const FuncProto &prototype = data.getFuncProto();
        if (!prototype.hasModel()) return false;
        TypeFactory *types = data.getArch()->types;
        const auto storage = [&](Datatype *result) {
            PrototypePieces pieces;
            pieces.model = data.getArch()->getModel(prototype.getModelName());
            pieces.firstVarArgSlot = -1;
            pieces.outtype = result;
            pieces.intypes.push_back(types->getBase(types->getSizeOfPointer(), TYPE_UINT));
            std::vector<ParameterPieces> assigned;
            if (pieces.model != nullptr) pieces.model->assignParameterStorage(pieces, assigned, true);
            return assigned.size() > 1 ? assigned[1] : ParameterPieces();
        };
        Address pointer;
        try {
            const ParameterPieces hidden = storage(types->getTypeArray(64, types->getBase(1, TYPE_UNKNOWN)));
            if ((hidden.flags & ParameterPieces::hiddenretparm) == 0
                || hidden.addr == storage(types->getTypeVoid()).addr) return false;
            pointer = hidden.addr;
        } catch (const LowlevelError &) {
            return false;
        }
        const Varnode *input = data.findVarnodeInput(types->getSizeOfPointer(), pointer);
        if (input == nullptr) return false;
        std::set<const Varnode *> visited{input};
        std::vector<const Varnode *> pending{input};
        while (!pending.empty() && visited.size() <= 256) {
            const Varnode *value = pending.back();
            pending.pop_back();
            for (auto iter = value->beginDescend(); iter != value->endDescend(); ++iter) {
                const PcodeOp *op = *iter;
                switch (op->code()) {
                case CPUI_COPY:
                case CPUI_INDIRECT:
                case CPUI_MULTIEQUAL:
                    if (visited.insert(op->getOut()).second) pending.push_back(op->getOut());
                    break;
                case CPUI_CALL:
                case CPUI_CALLIND:
                case CPUI_RETURN: break;
                default: return true;
                }
            }
        }
        return false;
    }

    // Whether what a function that ends in a jump leaves in `trial`'s register is no result of its own, though the
    // function it jumps to has one: it returns a structure through a pointer, or another path ends with what a library
    // function that returns nothing left there. Any other prototype may say so only for want of a known result (Go).
    static bool leavesNoResult(const ghidra::Funcdata &data, const ghidra::ParamTrial &trial) {
        using namespace ghidra;
        for (auto iter = data.beginOp(CPUI_RETURN); iter != data.endOp(CPUI_RETURN); ++iter) {
            const PcodeOp *ret = *iter;
            if (ret->isDead() || ret->getHaltType() != 0 || trial.getSlot() >= ret->numInput()) continue;
            const Varnode *value = ret->getIn(trial.getSlot());
            for (int4 depth = 0; depth < 16 && value->isWritten() && value->getDef()->code() == CPUI_COPY; ++depth)
                value = value->getDef()->getIn(0);
            const PcodeOp *left = value->getDef();
            if (left == nullptr || left->code() != CPUI_INDIRECT || !left->isIndirectCreation()
                || left->getIn(1)->getSpace()->getType() != IPTR_IOP) continue;
            const FuncCallSpecs *call = data.getCallSpecs(PcodeOp::getOpFromConst(left->getIn(1)->getAddr()));
            if (call != nullptr && call->isOutputLocked() && call->getOutputType()->getMetatype() == TYPE_VOID
                && extended(data.getArch()).libraryPrototype(call->getEntryAddress())) return true;
        }
        return returnsThroughPointer(data);
    }

    // Whether `vn`, in the register of the trial at `slot`, was made there and is in the register of another trial too.
    static bool madeInReturnRegister(ghidra::ParamActive *active, const ghidra::PcodeOp *ret,
                                     const ghidra::Varnode *vn, ghidra::int4 slot) {
        if (!vn->isWritten()) return false;
        for (ghidra::int4 i = 0; i < active->getNumTrials(); ++i) {
            const ghidra::ParamTrial &other = active->getTrial(i);
            if (other.getSlot() != slot && other.getSlot() < ret->numInput() && ret->getIn(other.getSlot()) == vn
                && other.getAddress() == vn->getAddr()) return true;
        }
        return false;
    }

    // Whether the value in `trial`'s register was moved there from the register of another trial. `vmov r0,s0` ends a
    // function that computes an integer in a float register: both registers then hold what the function may return, and
    // each seems to have a use besides; the one the value was moved to returns it.
    static bool movedToReturn(ghidra::ParamActive *active, const ghidra::PcodeOp *ret,
                              const ghidra::ParamTrial &trial) {
        const ghidra::Varnode *vn = ret->getIn(trial.getSlot());
        if (vn->getAddr() != trial.getAddress())  // The move is gone, its source is in both
            return madeInReturnRegister(active, ret, vn, trial.getSlot());
        if (vn->loneDescend() != ret) return false;
        while (vn->isWritten() && vn->getDef()->code() == ghidra::CPUI_COPY) {
            vn = vn->getDef()->getIn(0);
            if (madeInReturnRegister(active, ret, vn, trial.getSlot())) return true;
        }
        return false;
    }

    // Whether another trial returns what `trial`'s register holds (movedToReturn).
    static bool returnedElsewhere(ghidra::ParamActive *active, const ghidra::PcodeOp *ret,
                                  const ghidra::ParamTrial &trial) {
        const ghidra::Varnode *vn = ret->getIn(trial.getSlot());
        if (!vn->isWritten() || vn->getAddr() != trial.getAddress()) return false;
        for (ghidra::int4 i = 0; i < active->getNumTrials(); ++i) {
            const ghidra::ParamTrial &other = active->getTrial(i);
            if (other.getSlot() != trial.getSlot() && other.getSlot() < ret->numInput()
                && ret->getIn(other.getSlot()) == vn && other.getAddress() != vn->getAddr()) return true;
        }
        return false;
    }

    // Whether what `trial`'s register holds in the end is only what a system call was passed there: the kernel keeps
    // all registers but the result's, so one that also returns the second half of a result seems to return it.
    static bool passedToSystem(const ghidra::Funcdata &data, const ghidra::PcodeOp *ret,
                               const ghidra::ParamTrial &trial) {
        using namespace ghidra;
        const auto source = [](const Varnode *vn) {
            for (int4 depth = 0; depth < 16 && vn->isWritten(); ++depth) {
                const PcodeOp *def = vn->getDef();
                if (def->code() != CPUI_COPY && (def->code() != CPUI_SUBPIECE || def->getIn(1)->getOffset() != 0)) break;
                vn = def->getIn(0);
            }
            return vn;
        };
        const Varnode *value = source(ret->getIn(trial.getSlot()));
        for (int4 i = 0; i < data.numCalls(); ++i) {
            const FuncCallSpecs *call = data.getCallSpecs(i);
            const PcodeOp *op = call->getOp();
            if (op == nullptr || !extended(data.getArch()).systemCall(op->getAddr())) continue;
            for (int4 slot = 1; slot < op->numInput() && slot <= call->numParams(); ++slot) {
                const ProtoParameter *parameter = call->getParam(slot - 1);
                if (!trial.getAddress().justifiedContain(trial.getSize(), parameter->getAddress(),
                                                         parameter->getSize(), false)) {
                    const Varnode *passed = source(op->getIn(slot));
                    if (passed == value) return true;
                    if (passed->isConstant() && value->isConstant()
                        && passed->getOffset() == (value->getOffset() & calc_mask(passed->getSize()))) return true;
                }
            }
        }
        return false;
    }

    // Whether `vn`, what the function returns in a float register, is all of a value: Ghidra recovers the low half only
    // of a double. That of a call is what the function called returns.
    static bool isWhole(const ghidra::Funcdata &data, const ghidra::Varnode *vn) {
        using namespace ghidra;
        std::set<const Varnode *> visited{vn};
        std::vector<const Varnode *> pending{vn};
        while (!pending.empty()) {
            const Varnode *value = pending.back();
            pending.pop_back();
            if (visited.size() > 256) return false;
            if (!value->isWritten()) continue;
            const PcodeOp *def = value->getDef();
            // What a call leaves in the register, before it is known to be its result
            if (def->code() == CPUI_INDIRECT && def->isIndirectCreation()
                && def->getIn(1)->getSpace()->getType() == IPTR_IOP)
                def = PcodeOp::getOpFromConst(def->getIn(1)->getAddr());
            switch (def->code()) {
            case CPUI_COPY:
            case CPUI_CAST:
            case CPUI_MULTIEQUAL:
                for (int4 i = 0; i < def->numInput(); ++i)
                    if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
                break;
            case CPUI_CALL: {
                const FuncCallSpecs *call = data.getCallSpecs(def);
                if (call == nullptr) return false;
                if (!extended(data.getArch()).returnsOneFloatRegister(call->getEntryAddress())
                    && !(call->isOutputLocked() && call->getOutputType()->getMetatype() == TYPE_FLOAT
                         && call->getOutputType()->getSize() == value->getSize())) return false;
                break;
            }
            case CPUI_CALLIND:
            case CPUI_INDIRECT:
            case CPUI_SUBPIECE: return false;
            default: break;
            }
        }
        return extended(data.getArch()).returnsOneFloatRegister(data.getAddress());
    }

    // The call that left the halves `piece` joins in their two registers, if its result is still to be found.
    static ghidra::FuncCallSpecs *leftByCall(const ghidra::Funcdata &data, const ghidra::PcodeOp *piece) {
        using namespace ghidra;
        const PcodeOp *calls[2];
        for (int4 i = 0; i < 2; ++i) {
            const Varnode *half = piece->getIn(i);
            if (half->getSize() != 4 || !half->isWritten() || !half->getDef()->isIndirectCreation()
                || half->getDef()->getIn(1)->getSpace()->getType() != IPTR_IOP) return nullptr;
            calls[i] = PcodeOp::getOpFromConst(half->getDef()->getIn(1)->getAddr());
        }
        if (calls[0] != calls[1] || calls[0]->getOut() != nullptr
            || piece->getIn(0)->getAddr() != piece->getIn(1)->getAddr() + 4) return nullptr;
        FuncCallSpecs *call = data.getCallSpecs(calls[0]);
        return call != nullptr && call->isOutputActive() ? call : nullptr;
    }

    // Gives the calls that left `vn`, a double the function returns, that double as their result. Until a call has one,
    // Ghidra knows no bits of what it left, and drops the high half.
    static void settleCalls(ghidra::Funcdata &data, ghidra::Varnode *vn) {
        using namespace ghidra;
        std::set<const Varnode *> visited{vn};
        std::vector<Varnode *> pending{vn};
        while (!pending.empty() && visited.size() <= 256) {
            PcodeOp *def = pending.back()->getDef();
            pending.pop_back();
            if (def == nullptr) continue;
            if (def->code() == CPUI_COPY || def->code() == CPUI_MULTIEQUAL) {
                for (int4 i = 0; i < def->numInput(); ++i)
                    if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
                continue;
            }
            FuncCallSpecs *call = def->code() == CPUI_PIECE ? leftByCall(data, def) : nullptr;
            if (call == nullptr) continue;
            PcodeOp *op = call->getOp();
            Varnode *halves[] = {def->getIn(1), def->getIn(0)};
            Varnode *whole = data.newVarnode(8, halves[0]->getAddr());
            data.opSetOutput(op, whole);
            for (int4 i = 0; i < 2; ++i) {
                PcodeOp *left = halves[i]->getDef();
                PcodeOp *half = data.newOp(2, op->getAddr());
                data.opSetOpcode(half, CPUI_SUBPIECE);
                data.opSetInput(half, whole, 0);
                data.opSetInput(half, data.newConstant(4, 4 * i), 1);
                data.opSetOutput(half, halves[i]);
                data.opInsertAfter(half, op);
                Varnode *inputs[] = {left->getIn(0), left->getIn(1)};
                data.opDestroy(left);
                for (Varnode *input : inputs)
                    if (input != nullptr) data.deleteVarnode(input);
            }
            call->clearActiveOutput();
        }
    }

    // Whether `vn`, two float registers a function ends with (`d0`), is not two values on any path; `written` is set
    // where it was written as one on some, or left by a call and callers read it as one (`read`). `vcvt.f32.f64 s0,d0`
    // leaves a float beside half of what was there before.
    static bool isDouble(const ghidra::Funcdata &data, const ghidra::Varnode *vn, bool read, bool &written) {
        using namespace ghidra;
        std::set<const Varnode *> visited{vn};
        std::vector<const Varnode *> pending{vn};
        while (!pending.empty()) {
            const Varnode *value = pending.back();
            pending.pop_back();
            if (visited.size() > 256) return false;
            if (!value->isWritten()) continue;  // As the function was entered with it
            const PcodeOp *def = value->getDef();
            switch (def->code()) {
            case CPUI_INDIRECT: return false;
            case CPUI_PIECE:
                if (!read || leftByCall(data, def) == nullptr) return false;
                written = true;
                break;
            case CPUI_MULTIEQUAL:
                for (int4 i = 0; i < def->numInput(); ++i)
                    if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
                break;
            default: written = true;
            }
        }
        return true;
    }

    // Ghidra's ARM conventions return a double in two float registers, but it takes the first alone where the function
    // writes both as one. Makes that one trial for the double until resolved (splitDouble).
    static void joinDouble(ghidra::Funcdata &data, ghidra::ParamActive *active) {
        using namespace ghidra;
        for (int4 i = 0; i < active->getNumTrials(); ++i) {
            const ParamTrial &trial = active->getTrial(i);
            const int4 slot = trial.getSlot();
            const Address low = trial.getAddress();
            if (trial.getSize() != 4 || low.isBigEndian() || !isFloatRegisterInput(data.getFuncProto(), low, 4)
                || !isFloatRegisterInput(data.getFuncProto(), low + 4, 4)) continue;
            std::vector<std::pair<PcodeOp *, Varnode *>> values;
            const bool read = extended(data.getArch()).callersReadResult(data.getAddress(), low, 8);
            bool found = true, written = false;
            for (auto iter = data.beginOp(CPUI_RETURN); found && iter != data.endOp(CPUI_RETURN); ++iter) {
                PcodeOp *ret = *iter;
                if (ret->isDead() || ret->getHaltType() != 0) continue;
                PcodeOp *half = slot < ret->numInput() ? ret->getIn(slot)->getDef() : nullptr;
                found = half != nullptr && half->code() == CPUI_SUBPIECE && half->getIn(1)->getOffset() == 0
                    && half->getIn(0)->getSize() == 8 && half->getIn(0)->getAddr() == low
                    && isDouble(data, half->getIn(0), read, written);
                if (found) values.emplace_back(ret, half->getIn(0));
            }
            if (!found || !written) continue;
            for (const auto &value : values) data.opSetInput(value.first, value.second, slot);
            active->getTrial(i) = ParamTrial(low, 8, slot);
        }
    }

    // Gives each half of a double (joinDouble) that is a result its trial, as the convention has it.
    static void splitDouble(ghidra::Funcdata &data, ghidra::ParamActive *active) {
        using namespace ghidra;
        for (int4 i = 0, count = active->getNumTrials(); i < count; ++i) {
            const ParamTrial whole = active->getTrial(i);
            const Address low = whole.getAddress();
            if (whole.getSize() != 8 || !isFloatRegisterInput(data.getFuncProto(), low, 4)) continue;
            active->registerTrial(low + 4, 4);
            ParamTrial &high = active->getTrial(count);
            active->getTrial(i) = ParamTrial(low, 4, whole.getSlot());
            if (whole.isActive()) {
                active->getTrial(i).markActive();
                high.markActive();
            } else {
                active->getTrial(i).markInactive();
                high.markInactive();
            }
            for (auto iter = data.beginOp(CPUI_RETURN); iter != data.endOp(CPUI_RETURN); ++iter) {
                PcodeOp *ret = *iter;
                if (ret->isDead() || ret->getHaltType() != 0) continue;
                Varnode *value = ret->getIn(whole.getSlot());
                if (whole.isActive()) settleCalls(data, value);
                for (int4 offset : {0, 4}) {
                    PcodeOp *half = data.newOp(2, ret->getAddr());
                    data.opSetOpcode(half, CPUI_SUBPIECE);
                    Varnode *out = data.newVarnodeOut(4, low + offset, half);
                    data.opSetInput(half, value, 0);
                    data.opSetInput(half, data.newConstant(4, offset), 1);
                    data.opInsertBefore(half, ret);
                    if (offset == 0) data.opSetInput(ret, out, whole.getSlot());
                    else data.opInsertInput(ret, out, high.getSlot());
                }
            }
            return;
        }
    }

protected:
    bool settleResult(ghidra::Funcdata &data, ghidra::PcodeOp *ret, ghidra::ParamTrial &trial) override {
        using namespace ghidra;
        const ExtendedArchitecture &arch = extended(data.getArch());
        ParamActive *active = data.getActiveOutput();
        // Callers that read a double settle it, also where a path returns the function's own first parameter.
        const auto isRead = [&](const ParamTrial &result) {
            return arch.floatRegisterTyping && result.getSize() == 8
                && arch.callersReadResult(data.getAddress(), result.getAddress(), 8);
        };
        if (isRead(trial)) {
            trial.markActive();
            return true;
        }
        for (int4 i = 0; i < active->getNumTrials(); ++i)
            if (isRead(active->getTrial(i))) return true;
        if (returnedElsewhere(active, ret, trial)) return true;
        // The second register of a result, which the callers leave unread.
        if (!isFloatRegisterInput(data.getFuncProto(), trial.getAddress(), 4)
            && arch.callersIgnoreResult(data.getAddress(), trial.getAddress(), trial.getSize())) return true;
        if (passedToSystem(data, ret, trial)
            && !arch.callersReadResult(data.getAddress(), trial.getAddress(), trial.getSize())) return true;
        const bool jumps = returnsJumpResult(data, ret, trial);
        if (jumps && !arch.callersReadResult(data.getAddress(), trial.getAddress(), trial.getSize())
            && leavesNoResult(data, trial)) return true;
        // `s->w = sinf(x);` and `sinf(x);` leave the result where `return sinf(x);` does: the callers tell them apart.
        if (returnsCall(data, ret, trial.getSlot()) || jumps) {
            if (!arch.callersIgnoreResult(data.getAddress(), trial.getAddress(), trial.getSize())) trial.markActive();
            return true;
        }
        // A value callers read after the call is the result, also where the function stores it as well.
        if (!arch.callersReadResult(data.getAddress(), trial.getAddress(), trial.getSize())
            && !movedToReturn(active, ret, trial)) return false;
        AncestorRealistic ancestors;
        // It marks a trial that holds what a call left, which Ghidra takes in the first register only. What callers read
        // is a result in the second one too.
        ParamTrial read(trial);
        const bool core = !isFloatRegisterInput(data.getFuncProto(), trial.getAddress(), 4);
        if (ancestors.execute(ret, trial.getSlot(), core ? &read : &trial, false)) trial.markActive();
        return true;
    }
    void deriveResult(ghidra::Funcdata &data, ghidra::ParamActive *active) override {
        using namespace ghidra;
        std::vector<ParamTrial> results;
        for (int4 i = 0; i < active->getNumTrials(); ++i)
            if (active->getTrial(i).isActive()) results.push_back(active->getTrial(i));
        // A double (joinDouble) is whole already
        bool isFloat = results.size() == 1 && isFloatRegisterInput(data.getFuncProto(), results[0].getAddress(), 4);
        for (auto iter = data.beginOp(CPUI_RETURN); isFloat && iter != data.endOp(CPUI_RETURN); ++iter)
            if (results[0].getSize() != 8 && !(*iter)->isDead() && (*iter)->getHaltType() == 0)
                isFloat = results[0].getSlot() < (*iter)->numInput()
                    && isWhole(data, (*iter)->getIn(results[0].getSlot()));
        if (isFloat) static_cast<ExtendedArchitecture *>(data.getArch())->floatResults.insert(data.getAddress());
        splitDouble(data, active);
        ActionReturnRecovery::deriveResult(data, active);
    }

public:
    explicit RecoverResult(const std::string &group) : ActionReturnRecovery(group) {}
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new RecoverResult(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        ParamActive *active = data.getActiveOutput();
        if (active == nullptr) return 0;
        joinDouble(data, active);
        if (active->getNumPasses() == 0 && returnsKnownCall(data)) {
            if (active->getMaxPass() < 1) active->setMaxPass(1);
            active->finishPass();
            count += 1;
            return 0;
        }
        static_cast<ExtendedArchitecture *>(data.getArch())->floatResults.erase(data.getAddress());
        return ActionReturnRecovery::apply(data);
    }
};

// Takes a constant passed as a pointer-sized integer for a string's address where integerPointerArgument allows it: a
// prototype recovered from the callee's own use of the parameter (as `uint4`) does not know better.
class FindStringArguments : public ghidra::ActionConstantPtr {
    ghidra::int4 passes = 0;

    static ghidra::SymbolEntry *stringAt(ghidra::Funcdata &data, const ghidra::Varnode *vn, const ghidra::PcodeOp *op,
                                         ghidra::Address &address, ghidra::uintb &encoding) {
        using namespace ghidra;
        Architecture *arch = data.getArch();
        const int4 slot = op->getSlot(vn);
        if (slot == 0 || vn->isTypeLock() || vn->getTypeReadFacing(op)->getMetatype() == TYPE_PTR) return nullptr;
        const FuncCallSpecs *call = data.getCallSpecs(op);
        if (call == nullptr || !call->isInputLocked() || call->numParams() < slot) return nullptr;
        const type_metatype meta = call->getParam(slot - 1)->getType()->getMetatype();
        if (meta != TYPE_INT && meta != TYPE_UINT) return nullptr;
        auto space = std::find_if(arch->inferPtrSpaces.begin(), arch->inferPtrSpaces.end(),
                                  [&](const AddrSpace *known) { return int4(known->getAddrSize()) == vn->getSize(); });
        const uintb value = vn->getOffset();
        if (space == arch->inferPtrSpaces.end()
            || !extended(arch).integerPointerArgument(call->getEntryAddress(), value)
            || value < (*space)->getPointerLowerBound() || value > (*space)->getPointerUpperBound()
            || bit_transitions(value, vn->getSize()) < 3) return nullptr;  // A single bit or a mask
        address = arch->resolveConstant(*space, value, vn->getSize(), op->getAddr(), encoding);
        if (address.isInvalid()) return nullptr;
        SymbolEntry *entry = data.getScopeLocal()->getParent()->queryContainer(address, 1, Address());
        if (entry == nullptr || entry->getAddr() != address) return nullptr;
        const Datatype *type = entry->getSymbol()->getType();
        return type->getMetatype() == TYPE_ARRAY && static_cast<const TypeArray *>(type)->getBase()->isCharPrint()
            ? entry : nullptr;
    }

public:
    explicit FindStringArguments(const std::string &group) : ActionConstantPtr(group) {}
    void reset(ghidra::Funcdata &data) override {
        passes = 0;
        ActionConstantPtr::reset(data);
    }
    ghidra::Action *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new FindStringArguments(getGroup()) : nullptr;
    }
    ghidra::int4 apply(ghidra::Funcdata &data) override {
        using namespace ghidra;
        if (data.hasTypeRecoveryStarted() && passes < 4) {
            passes += 1;
            AddrSpace *constants = data.getArch()->getConstantSpace();
            auto end = data.endLoc(constants);
            for (auto iter = data.beginLoc(constants); iter != end;) {
                Varnode *vn = *iter++;
                if (!vn->isConstant()) break;  // New ones may come between
                if (vn->getOffset() == 0 || vn->isPtrCheck() || vn->hasNoDescend() || vn->isSpacebase()) continue;
                PcodeOp *op = vn->loneDescend();
                if (op == nullptr || (op->code() != CPUI_CALL && op->code() != CPUI_CALLIND)) continue;
                Address address;
                uintb encoding;
                SymbolEntry *entry = stringAt(data, vn, op, address, encoding);
                if (entry == nullptr) continue;
                vn->setPtrCheck();
                data.spacebaseConstant(op, op->getSlot(vn), entry, address, encoding, vn->getSize());
                count += 1;
            }
        }
        return ActionConstantPtr::apply(data);
    }
};

// A value the function is entered with in a float argument register and that nothing types (only copied or passed on)
// is a float, and evidence from elsewhere (inferenceHint) counts as the value's own uses do, the most specific first.
// Neither locks a type.
inline ghidra::Datatype *ExtendedArchitecture::startingType(const ghidra::Funcdata &data, ghidra::Varnode *vn,
                                                            ghidra::Datatype *type, bool &needsBlock) const {
    using namespace ghidra;
    if (vn->isTypeLock()) return type;
    const SymbolEntry *entry = vn->getSymbolEntry();
    const Symbol *symbol = entry == nullptr ? nullptr : entry->getSymbol();
    const bool isTyped = symbol != nullptr && symbol->isTypeLocked() && !symbol->isSizeTypeLocked();
    // Where only the size of the variable is given, its type is still to be found.
    if (symbol != nullptr && symbol->isTypeLocked() && !isTyped) type = vn->getLocalType(needsBlock);
    if (vn->isInput() && type->getMetatype() == TYPE_UNKNOWN
        && isFloatRegisterInput(data.getFuncProto(), vn->getAddr(), vn->getSize()))
        type = types->getBase(vn->getSize(), TYPE_FLOAT);
    if (isTyped) return type;
    Datatype *hint = inferenceHint(data, vn);
    return hint != nullptr && hint->getSize() == vn->getSize() && hint->typeOrder(*type) < 0 ? hint : type;
}

inline std::vector<ghidra::Action *> &actionsOf(ghidra::ActionGroup *group) {
    // Only a group's own class may name its list, but it may name it for any group.
    struct Members : public ghidra::ActionGroup {
        static std::vector<ghidra::Action *> &of(ghidra::ActionGroup *group) { return group->*(&Members::list); }
    };
    return Members::of(group);
}

// Puts a `Replacement` in the place of every `Original` in a tree of actions and returns how many there were.
template <typename Original, typename Replacement> int replaceAction(ghidra::Action *action) {
    auto *group = dynamic_cast<ghidra::ActionGroup *>(action);
    if (group == nullptr) return 0;
    int replaced = 0;
    for (ghidra::Action *&member : actionsOf(group)) {
        if (dynamic_cast<Original *>(member) == nullptr) {
            replaced += replaceAction<Original, Replacement>(member);
            continue;
        }
        ghidra::Action *replacement = new Replacement(member->getGroup());
        delete member;
        member = replacement;
        replaced += 1;
    }
    return replaced;
}

// Finds the return address behind a jump where paths join: a call on one of them may have changed the stack slot it was
// saved in, as far as Ghidra knows, so the jump's target is one of two values. Ghidra takes each of them for the return
// address (Funcdata::testForReturnAddress) but not their join. Only for the copy of a function it makes to find where a
// jump goes: the function itself then has a return there.
class FollowReturnAddress : public ghidra::Rule {
    // The return address as the function was entered with it, if that is what `vn` is on every path; otherwise null.
    static ghidra::Varnode *returnAddress(const ghidra::Funcdata &data, ghidra::Varnode *vn) {
        using namespace ghidra;
        const VarnodeData &storage = data.getArch()->defaultReturnAddr;
        if (storage.space == nullptr) return nullptr;
        Varnode *found = nullptr;
        std::set<const Varnode *> visited{vn};
        std::vector<Varnode *> pending{vn};
        while (!pending.empty()) {
            Varnode *value = pending.back();
            pending.pop_back();
            if (visited.size() > 256) return nullptr;
            if (!value->isWritten()) {
                if (!value->isInput() || value->getSpace() != storage.space || value->getOffset() != storage.offset
                    || value->getSize() != int4(storage.size)) return nullptr;
                found = value;
                continue;
            }
            PcodeOp *def = value->getDef();
            int4 count = 1;
            switch (def->code()) {
            case CPUI_COPY:
            case CPUI_INDIRECT: break;
            case CPUI_INT_AND:  // The instruction set bit masked off
                if (!def->getIn(1)->isConstant()) return nullptr;
                break;
            case CPUI_MULTIEQUAL: count = def->numInput(); break;
            default: return nullptr;
            }
            for (int4 i = 0; i < count; ++i)
                if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
        }
        return found;
    }

public:
    explicit FollowReturnAddress(const std::string &group) : Rule(group, 0, "followreturnaddress") {}
    ghidra::Rule *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new FollowReturnAddress(getGroup()) : nullptr;
    }
    void getOpList(std::vector<ghidra::uint4> &operations) const override {
        operations.push_back(ghidra::CPUI_BRANCHIND);
    }
    ghidra::int4 applyOp(ghidra::PcodeOp *op, ghidra::Funcdata &data) override {
        if (!data.isJumptableRecoveryOn()) return 0;
        ghidra::Varnode *address = returnAddress(data, op->getIn(0));
        if (address == nullptr || address == op->getIn(0)) return 0;
        data.opSetInput(op, address, 0);
        return 1;
    }
};

// The call that `op` says may change a value, or null: Ghidra does not know, and nothing else says so.
inline const ghidra::PcodeOp *changingCall(const ghidra::PcodeOp *op) {
    using namespace ghidra;
    if (op->isIndirectCreation() || op->getOut()->isPersist() || op->getIn(1)->getSpace()->getType() != IPTR_IOP)
        return nullptr;
    const PcodeOp *cause = PcodeOp::getOpFromConst(op->getIn(1)->getAddr());
    return cause->code() == CPUI_CALL || cause->code() == CPUI_CALLIND ? cause : nullptr;
}

// Whether `vn` is one constant on every path, if none of the calls that `keeps` accepts changes it.
template <typename Keeps>
bool constantThroughCalls(const ghidra::Varnode *vn, const Keeps &keeps, ghidra::uintb &constant) {
    using namespace ghidra;
    bool found = false;
    std::set<const Varnode *> visited{vn};
    std::vector<const Varnode *> pending{vn};
    while (!pending.empty()) {
        const Varnode *value = pending.back();
        pending.pop_back();
        if (visited.size() > 256) return false;
        if (value->isConstant()) {
            if (found && value->getOffset() != constant) return false;
            constant = value->getOffset();
            found = true;
            continue;
        }
        if (!value->isWritten()) return false;
        const PcodeOp *def = value->getDef();
        int4 count = 1;
        if (def->code() == CPUI_MULTIEQUAL) count = def->numInput();
        else if (def->code() != CPUI_COPY && (def->code() != CPUI_INDIRECT || !keeps(def))) return false;
        for (int4 i = 0; i < count; ++i)
            if (visited.insert(def->getIn(i)).second) pending.push_back(def->getIn(i));
    }
    return found;
}

// Follows the global pointer through calls. The compiler keeps it in a register that Ghidra takes a call to change
// where it knows that the callee does not (`move $t2, $gp`), and reads the global table through it afterwards.
class FollowGlobalPointer : public ghidra::Rule {
public:
    explicit FollowGlobalPointer(const std::string &group) : Rule(group, 0, "followglobalpointer") {}
    ghidra::Rule *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new FollowGlobalPointer(getGroup()) : nullptr;
    }
    void getOpList(std::vector<ghidra::uint4> &operations) const override {
        operations.push_back(ghidra::CPUI_INDIRECT);
    }
    ghidra::int4 applyOp(ghidra::PcodeOp *op, ghidra::Funcdata &data) override {
        const ExtendedArchitecture &arch = extended(data.getArch());
        ghidra::uintb constant = 0;
        const auto keeps = [](const ghidra::PcodeOp *effect) { return changingCall(effect) != nullptr; };
        if (arch.globalPointerRegister.space == nullptr
            || op->getOut()->getSize() != ghidra::int4(arch.globalPointerRegister.size) || !keeps(op)
            || !constantThroughCalls(op->getIn(0), keeps, constant) || constant != arch.globalPointer) return 0;
        data.totalReplaceConstant(op->getOut(), arch.globalPointer);
        data.opDestroy(op);
        return 1;
    }
};

// Follows the address a call goes to through earlier calls, such as the same one in a loop. Code that calls through a
// register it has not written since relies on those calls to leave it alone, which the compiler knows of them. Not so
// where they may put the next address: in a register that returns a value, or on the stack.
class FollowCalledAddress : public ghidra::Rule {
public:
    explicit FollowCalledAddress(const std::string &group) : Rule(group, 0, "followcalledaddress") {}
    ghidra::Rule *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new FollowCalledAddress(getGroup()) : nullptr;
    }
    void getOpList(std::vector<ghidra::uint4> &operations) const override {
        operations.push_back(ghidra::CPUI_CALLIND);
    }
    ghidra::int4 applyOp(ghidra::PcodeOp *op, ghidra::Funcdata &data) override {
        using namespace ghidra;
        const Varnode *target = op->getIn(0);
        if (target->isConstant()) return 0;
        const auto keeps = [&data](const PcodeOp *effect) {
            const PcodeOp *cause = changingCall(effect);
            const FuncCallSpecs *call = cause == nullptr ? nullptr : data.getCallSpecs(cause);
            const Varnode *value = effect->getOut();
            return call != nullptr && value->getSpace()->getType() == IPTR_PROCESSOR
                && call->characterizeAsOutput(value->getAddr(), value->getSize()) == ParamEntry::no_containment;
        };
        uintb constant = 0;
        if (!constantThroughCalls(target, keeps, constant)) return 0;
        data.opSetInput(op, data.newConstant(target->getSize(), constant), 0);
        return 1;
    }
};

// The operation that says whether a system call failed, in the register the kernel says so in.
constexpr const char *systemCallFailed = "__syscall_failed";

// Drops it where nobody asks. Ghidra keeps every operation of a processor that it does not know, whether its result is
// used or not.
class DropUnusedFailure : public ghidra::Rule {
public:
    explicit DropUnusedFailure(const std::string &group) : Rule(group, 0, "dropunusedfailure") {}
    ghidra::Rule *clone(const ghidra::ActionGroupList &groups) const override {
        return groups.contains(getGroup()) ? new DropUnusedFailure(getGroup()) : nullptr;
    }
    void getOpList(std::vector<ghidra::uint4> &operations) const override {
        operations.push_back(ghidra::CPUI_CALLOTHER);
    }
    ghidra::int4 applyOp(ghidra::PcodeOp *op, ghidra::Funcdata &data) override {
        using namespace ghidra;
        const Varnode *result = op->getOut();
        if (result != nullptr && !result->hasNoDescend()) return 0;
        const UserPcodeOp *operation = data.getArch()->userops.getOp(uint4(op->getIn(0)->getOffset()));
        if (operation == nullptr || operation->getName() != systemCallFailed) return 0;
        data.opDestroy(op);
        return 1;
    }
};

// Whether `op` takes the constant `vn` as a whole value, so that it can be an address by itself.
inline bool takesWholeValue(const ghidra::PcodeOp *op, const ghidra::Varnode *vn) {
    using namespace ghidra;
    switch (op->code()) {
        case CPUI_CALL:
        case CPUI_CALLIND:
        case CPUI_RETURN:
            return op->getIn(0) != vn;
        case CPUI_STORE:
            return op->getIn(2) == vn;
        case CPUI_COPY:
            // One that is not written out goes by what takes it: in a calculation the type matters.
            return !op->getOut()->isImplied()
                || (op->getOut()->loneDescend() != nullptr && takesWholeValue(op->getOut()->loneDescend(), op->getOut()));
        case CPUI_INDIRECT:
        case CPUI_MULTIEQUAL:
        case CPUI_INT_EQUAL:
        case CPUI_INT_NOTEQUAL:
            return true;
        default:
            return false;
    }
}

// `f(&counter)` rather than `f(0x20000010)`: Ghidra names an address by the symbol there, and a global that is only
// named has none.
inline void Printer::pushConstant(ghidra::uintb value, const ghidra::Datatype *type, tagtype tag,
                                  const ghidra::Varnode *vn, const ghidra::PcodeOp *op, ghidra::uint4 displayFormat) {
    using namespace ghidra;
    const type_metatype meta = type->getMetatype();
    const bool integer = (meta == TYPE_INT || meta == TYPE_UINT) && !type->isCharPrint() && !type->isEnumType();
    const bool pointer = meta == TYPE_PTR
        && static_cast<const TypePointer *>(type)->getPtrTo()->getMetatype() != TYPE_CODE;
    if (tag == vartoken && vn != nullptr && op != nullptr && displayFormat == 0
        && (integer || pointer || meta == TYPE_UNKNOWN)
        && type->getSize() == int4(glb->getDefaultDataSpace()->getAddrSize()) && takesWholeValue(op, vn)) {
        const std::string *name = static_cast<const ExtendedArchitecture *>(glb)->addressedName(value);
        if (name != nullptr) {
            // Constant text says more than its name.
            const TypePointer *text = pointer ? static_cast<const TypePointer *>(type) : nullptr;
            if (text != nullptr && text->getPtrTo()->isCharPrint() && pushPtrCharConstant(value, text, vn, op)) return;
            pushOp(&addressof, op);
            pushAtom(Atom(*name, vartoken, EmitMarkup::var_color, op, vn));
            return;
        }
    }
    PrintC::pushConstant(value, type, tag, vn, op, displayFormat);
}

// Adds a rule to each pool of `action` called `name`; returns how many there are.
template <typename Added> int addRule(ghidra::Action *action, const std::string &name, const std::string &group) {
    if (auto *pool = dynamic_cast<ghidra::ActionPool *>(action)) {
        if (pool->getName() != name) return 0;
        pool->addRule(new Added(group));
        return 1;
    }
    int added = 0;
    if (auto *members = dynamic_cast<ghidra::ActionGroup *>(action))
        for (ghidra::Action *member : actionsOf(members)) added += addRule<Added>(member, name, group);
    return added;
}

inline void ExtendedArchitecture::buildInstructions(ghidra::DocumentStorage &store) {
    using namespace ghidra;
    Architecture::buildInstructions(store);
    auto replace = [this](OpCode code, TypeOp *operation) {
        delete inst[code];
        inst[code] = operation;
    };
    replace(CPUI_CALL, new CallOperation(types));
    replace(CPUI_LOAD, new LoadOperation(types));
    replace(CPUI_STORE, new StoreOperation(types));
    replace(CPUI_RETURN, new ReturnOperation(types));
}

inline void ExtendedArchitecture::buildAction(ghidra::DocumentStorage &store) {
    using namespace ghidra;
    alignStackSlots(*this, store.getTag("compiler_spec"));  // The first step of ours after the models are read
    Architecture::buildAction(store);
    // Every other set of actions is made from this one.
    Action *all = allacts.setCurrent("universal");
    auto *restarts = dynamic_cast<ActionRestartGroup *>(all);
    if (restarts == nullptr || replaceAction<ActionStart, StartAnalysis>(all) != 1
        || replaceAction<ActionDeindirect, ResolveCalls>(all) != 1
        || replaceAction<ActionVarnodeProps, FoldTableEntries>(all) != 1
        || replaceAction<ActionNameVars, NameVariables>(all) != 1
        || replaceAction<ActionPrototypeTypes, NameRegisters>(all) != 1
        || replaceAction<ActionFuncLink, LinkCalls>(all) != 1
        || replaceAction<ActionActiveParam, RecoverArguments>(all) != 1
        || replaceAction<ActionInputPrototype, RecoverParameters>(all) != 1
        || replaceAction<ActionDirectWrite, MarkParameters>(all) != 4
        || replaceAction<ActionReturnRecovery, RecoverResult>(all) != 1
        || replaceAction<ActionActiveReturn, RecoverCallResults>(all) != 1
        || replaceAction<ActionConstantPtr, FindStringArguments>(all) != 1
        || addRule<FollowReturnAddress>(all, "oppool1", "stackvars") != 1
        || addRule<FollowGlobalPointer>(all, "oppool1", "analysis") != 1
        || addRule<FollowCalledAddress>(all, "oppool1", "analysis") != 1
        || addRule<DropUnusedFailure>(all, "oppool1", "deadcode") != 1)
        throw LowlevelError("Ghidra's actions are not those rampage extends");
    // Once is Ghidra's limit. A call or a jump that turns out to be direct, dead code to remove later and a switch with
    // more cases than there were at first each start the analysis over, but not twice.
    setMaximumRestarts(*restarts, 4);
    allacts.resetDefaults();
}

} // namespace rampage
