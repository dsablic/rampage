// Decides, while Ghidra follows a function's flow, which jumps are calls to other functions and which calls do not
// return. Ghidra asks the translator for one instruction's p-code at a time, in the order it follows them; the
// translator hands each to the FlowWalk of the function at hand, which changes it before Ghidra sees it.
#pragma once

#include "funcdata.hh"
#include "jumptable.hh"

#include <algorithm>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace rampage {

// What a FlowWalk asks about other functions.
struct FunctionEntries {
    virtual ~FunctionEntries() = default;
    // Whether a direct jump to `entry` from another function whose frame is gone is a call to the function there
    // followed by a return (a tail call), rather than flow into more of the jumping function's own code.
    virtual bool jumpCallsFunction(const ghidra::Address &entry) const = 0;
    // Whether jumpCallsFunction holds for any address. If not, no jump and no call is changed.
    virtual bool jumpsCallFunctions() const = 0;
    // Whether `entry` is certain to start a function of its own, which no code before it runs into on its frame: a call
    // right before it did not return.
    virtual bool startsSeparateFunction(const ghidra::Address &entry) const = 0;
    // Where the function at `entry`, which the one at `caller` calls by such a jump, returns its value, which is then
    // the caller's too; null where it returns none or that is not known.
    virtual const ghidra::VarnodeData *jumpResult(const ghidra::Address &caller,
                                                  const ghidra::Address &entry) const = 0;
    // Where the indirect jump at `site` in the function at `caller` was found to go, to a function; null if not known.
    virtual const ghidra::Address *resolvedJump(const ghidra::Address &caller, const ghidra::Address &site) const = 0;
    // Whether the table Ghidra recovered for a jump of `function` has a target that is no case of the switch there.
    virtual bool contradictsCases(const ghidra::Address &function, const ghidra::JumpTable &table) const = 0;
};

// A function has more operations than are to be followed.
struct FlowTooLarge : ghidra::LowlevelError {
    FlowTooLarge() : LowlevelError("Function too large to follow") {}
};

// One p-code operation as the translator emits it.
struct RawOperation {
    ghidra::Address address;
    ghidra::OpCode code;
    bool hasOutput;
    ghidra::VarnodeData output;
    std::vector<ghidra::VarnodeData> inputs;

    void emit(ghidra::PcodeEmit &emit) {
        emit.dump(address, code, hasOutput ? &output : nullptr, inputs.data(), ghidra::int4(inputs.size()));
    }
};

class RawInstruction : public ghidra::PcodeEmit {
public:
    std::vector<RawOperation> operations;

    void dump(const ghidra::Address &addr, ghidra::OpCode opc, ghidra::VarnodeData *outvar, ghidra::VarnodeData *vars,
              ghidra::int4 isize) override {
        operations.push_back({addr, opc, outvar != nullptr, outvar != nullptr ? *outvar : ghidra::VarnodeData(),
                              std::vector<ghidra::VarnodeData>(vars, vars + isize)});
    }
};

// `goto f` becomes a CALL to f and a RETURN. `if (c) goto f`, when it ends the instruction, becomes a branch to the
// next instruction where c is false, then the CALL and the RETURN. A jump to the function's own entry stays a loop, and
// one made while the frame may still be there is flow into code that uses the frame, whatever else calls that code. To
// know, the stack pointer is followed from the entry along the first path to each instruction.
//
// A jump through a table of functions is a call and a return as well, not a switch whose cases are the functions. That
// shows only once Ghidra has the table, so the walk notes the jump and starts over.
//
// The path ends at a call, or at the nops behind it, when what follows is no code the call can return to: a literal the
// function loads, or the start of another function while this one's frame is still there. The callee does not return,
// though nothing else says so.
//
// The loop with which compilers touch each page of a large frame (`sub sp, sp, #4096; str xzr, [sp]; cmp sp, x9; b.ne`)
// becomes its first round and one subtraction, or Ghidra would not know the stack pointer in the rest of the function.
class FlowWalk {
    // Storage known to hold the stack pointer's value at the function's entry plus a constant.
    using Storage = std::pair<ghidra::Address, ghidra::int4>;
    using Frame = std::map<Storage, ghidra::uintb>;
    // The frames an address may be reached with (an instruction may run on a condition); none if unknown.
    using Frames = std::vector<Frame>;

    ghidra::Funcdata &data;
    const ghidra::Architecture &arch;
    const FunctionEntries &entries;
    // The jumps through a table of functions, from one walk to the next, with the function if there is only one.
    std::map<ghidra::Address, ghidra::Address> &tableCalls;
    const bool wanted;
    const size_t limit;  // how many operations it follows; none if 0
    size_t followed = 0;
    std::set<ghidra::Address> visited;
    std::map<ghidra::Address, Frames> frames;  // at addresses still to visit, and after indirect jumps
    Frame constants;  // what the instruction at hand holds in temporaries: `add sp, sp, #n` on AArch64
    std::set<ghidra::Address> tables;  // the indirect jumps whose targets have their frames
    std::set<ghidra::Address> literals;  // constant addresses that instructions so far load from
    // An instruction as the translator gave it, and the frames it was reached with.
    struct Step {
        ghidra::Address address;
        std::vector<RawOperation> operations;
        Frames before;
    };
    std::vector<Step> steps;  // the last few instructions, each right behind the one before
    ghidra::Address behindSteps;
    ghidra::Address calledFrom;  // the last call instruction, while only nops have followed it
    ghidra::Address calledTo;  // the address after that call and the nops
    std::vector<ghidra::Address> halts;  // instructions given a RETURN that is none
    ghidra::int4 checkedTables = 0;

    static bool isConstant(const ghidra::VarnodeData &value) {
        return value.space->getType() == ghidra::IPTR_CONSTANT;
    }
    static Storage storageOf(const ghidra::VarnodeData &value) {
        return Storage(value.getAddr(), ghidra::int4(value.size));
    }
    static bool overlap(const Storage &a, const Storage &b) {
        return a.first.overlap(0, b.first, b.second) >= 0 || b.first.overlap(0, a.first, a.second) >= 0;
    }
    const ghidra::VarnodeData &stackPointer() const { return arch.getStackSpace()->getSpacebase(0); }

    // Adds the frames of another path, up to a small number.
    static void merge(Frames &into, const Frames &from) {
        for (const Frame &frame : from) {
            if (into.size() >= 4) return;
            if (std::find(into.begin(), into.end(), frame) == into.end()) into.push_back(frame);
        }
    }

    // Whether in one of the frames the stack pointer is known to be what it was at the function's entry.
    bool isFrameGone(const Frames &now) const {
        const Storage pointer = storageOf(stackPointer());
        return std::any_of(now.begin(), now.end(), [&](const Frame &frame) {
            auto found = frame.find(pointer);
            return found != frame.end() && found->second == 0;
        });
    }

    bool constantValue(const ghidra::VarnodeData &value, ghidra::uintb &result) const {
        const auto found = constants.find(storageOf(value));
        if (!isConstant(value) && found == constants.end()) return false;
        result = isConstant(value) ? value.offset : found->second;
        return true;
    }

    // Follows the constants of one instruction, up to a branch in it: what comes after may be skipped.
    void computeConstant(const RawOperation &op) {
        using namespace ghidra;
        if (!op.hasOutput || op.output.space->getType() != IPTR_INTERNAL) return;
        uintb value = 0, shift = 0;
        bool known = (op.code == CPUI_COPY || op.code == CPUI_INT_ZEXT || op.code == CPUI_INT_LEFT)
            && constantValue(op.inputs[0], value);
        if (known && op.code == CPUI_INT_LEFT) {
            known = constantValue(op.inputs[1], shift) && shift < 64;
            if (known) value <<= shift;
        }
        if (known) constants[storageOf(op.output)] = value & calc_mask(op.output.size);
        else constants.erase(storageOf(op.output));
    }

    // Copies and constant offsets of a known value are known; whatever else is written is not.
    void update(Frame &frame, const RawOperation &op) const {
        using namespace ghidra;
        if (op.code == CPUI_CALL || op.code == CPUI_CALLIND) {
            // What a call instruction pushes, the callee pops.
            auto pointer = frame.find(storageOf(stackPointer()));
            if (pointer == frame.end()) return;
            const int4 extrapop = arch.defaultfp->getExtraPop();
            if (extrapop == ProtoModel::extrapop_unknown) frame.erase(pointer);
            else pointer->second = (pointer->second + uintb(intb(extrapop))) & calc_mask(stackPointer().size);
            return;
        }
        if (!op.hasOutput) return;
        bool known = false;
        uintb value = 0, offset = 0;
        if (op.code == CPUI_COPY || op.code == CPUI_INT_ADD || op.code == CPUI_INT_SUB) {
            const size_t base = op.code == CPUI_INT_ADD && constantValue(op.inputs[0], offset) ? 1 : 0;
            auto found = frame.find(storageOf(op.inputs[base]));
            if (found != frame.end() && (op.code == CPUI_COPY || constantValue(op.inputs[1 - base], offset))) {
                known = true;
                value = found->second;
                if (op.code == CPUI_INT_ADD) value += offset;
                else if (op.code == CPUI_INT_SUB) value -= offset;
                value &= calc_mask(op.inputs[base].size);
            }
        }
        const Storage out = storageOf(op.output);
        for (auto iter = frame.begin(); iter != frame.end();) {
            iter = overlap(out, iter->first) ? frame.erase(iter) : std::next(iter);
        }
        if (known) frame[out] = value;
    }

    // What a probe loop computes with: a constant, or the stack pointer's value at the function's entry plus one.
    struct Value {
        bool relative;
        ghidra::uintb offset;
    };
    using Values = std::map<Storage, Value>;

    static bool valueOf(const Values &values, const ghidra::VarnodeData &input, Value &result) {
        if (isConstant(input)) {
            result = {false, input.offset};
            return true;
        }
        const auto found = values.find(storageOf(input));
        if (found == values.end()) return false;
        result = found->second;
        return true;
    }

    static bool compute(const Values &values, const RawOperation &op, Value &result) {
        using namespace ghidra;
        Value a, b{false, 0};
        if (op.inputs.empty() || op.inputs.size() > 2 || !valueOf(values, op.inputs[0], a)) return false;
        if (op.inputs.size() == 2 && !valueOf(values, op.inputs[1], b)) return false;
        const uintb mask = calc_mask(op.inputs[0].size);
        switch (op.code) {
        case CPUI_COPY: result = a; break;
        case CPUI_INT_ZEXT:
            if (a.relative) return false;
            result = a;
            break;
        case CPUI_INT_LEFT:
            if (a.relative || b.relative || b.offset >= 64) return false;
            result = {false, a.offset << b.offset};
            break;
        case CPUI_INT_ADD:
            if (a.relative && b.relative) return false;
            result = {a.relative || b.relative, a.offset + b.offset};
            break;
        case CPUI_INT_SUB:
            if (b.relative && !a.relative) return false;
            result = {a.relative != b.relative, a.offset - b.offset};
            break;
        case CPUI_INT_EQUAL:
        case CPUI_INT_NOTEQUAL:
            if (a.relative != b.relative) return false;
            result = {false, uintb(((a.offset & mask) == (b.offset & mask)) == (op.code == CPUI_INT_EQUAL))};
            return true;
        case CPUI_BOOL_NEGATE:
            result = {false, a.offset ^ 1};
            return true;
        default: return false;
        }
        result.offset &= calc_mask(op.output.size);
        return true;
    }

    // How far the stack pointer moves after the first round of the loop that starts at step `first` and ends with the
    // branch at the end of the last one. False if that is no loop that only probes the stack.
    bool probedSize(size_t first, const Frame &frame, ghidra::uintb &size) const {
        using namespace ghidra;
        const Storage pointer = storageOf(stackPointer());
        const uintb mask = calc_mask(stackPointer().size);
        Values values;
        for (const auto &held : frame) values[held.first] = {true, held.second};
        uintb start = 0;
        for (int4 round = 0; round < 0x4000; ++round) {
            for (size_t i = first; i < steps.size(); ++i) {
                for (const RawOperation &op : steps[i].operations) {
                    Value value;
                    if (op.code == CPUI_CBRANCH) {
                        if (i + 1 != steps.size() || &op != &steps[i].operations.back()
                            || !valueOf(values, op.inputs[1], value) || value.relative) return false;
                        const auto now = values.find(pointer);
                        if (now == values.end() || !now->second.relative) return false;
                        if (round == 0) start = now->second.offset;
                        size = (start - now->second.offset) & mask;
                        if (size > mask / 2) return false;  // It grows downwards
                        if (value.offset == 0) return true;
                        continue;
                    }
                    const bool memory = op.code == CPUI_LOAD || op.code == CPUI_STORE;
                    if (memory ? !valueOf(values, op.inputs[1], value) || !value.relative
                               : op.code >= CPUI_BRANCH && op.code <= CPUI_RETURN) return false;
                    if (!op.hasOutput) continue;
                    // Nothing but the stack pointer and flags may hold something else after each round.
                    if (op.output.space->getType() != IPTR_INTERNAL && storageOf(op.output) != pointer
                        && op.output.size != 1) return false;
                    const bool known = !memory && compute(values, op, value);
                    const Storage out = storageOf(op.output);
                    for (auto iter = values.begin(); iter != values.end();)
                        iter = overlap(out, iter->first) ? values.erase(iter) : std::next(iter);
                    if (known) values[out] = value;
                }
            }
        }
        return false;
    }

    // Leaves the instruction at hand, the last step, without its branch if that closes a probe loop.
    bool endProbeLoop(std::vector<RawOperation> &operations, const ghidra::Address &address) const {
        using namespace ghidra;
        if (operations.empty() || operations.back().code != CPUI_CBRANCH) return false;
        const Address head = operations.back().inputs[0].getAddr();
        const auto first =
            std::find_if(steps.begin(), steps.end(), [&](const Step &step) { return step.address == head; });
        if (first == steps.end() || first->before.empty()) return false;
        uintb size = 0;
        for (size_t i = 0; i < first->before.size(); ++i) {
            uintb other = 0;
            if (!probedSize(size_t(first - steps.begin()), first->before[i], other) || (i != 0 && other != size))
                return false;
            size = other;
        }
        operations.pop_back();
        const VarnodeData &pointer = stackPointer();
        if (size != 0)
            operations.push_back({address, CPUI_INT_SUB, true, pointer,
                                  {pointer, {arch.getConstantSpace(), size, pointer.size}}});
        return true;
    }

    // Remembers the instruction at hand.
    void addStep(const std::vector<RawOperation> &operations, const ghidra::Address &address,
                 const ghidra::Address &next) {
        if (address != behindSteps) steps.clear();
        else if (steps.size() >= 6) steps.erase(steps.begin());
        const auto known = frames.find(address);
        steps.push_back({address, operations, known != frames.end() ? known->second : Frames()});
        behindSteps = next;
    }

    // A jump table's targets are reached with the frame of the jump.
    void enterTables() {
        for (ghidra::int4 i = 0; i < data.numJumpTables(); ++i) {
            const ghidra::JumpTable *table = data.getJumpTable(i);
            auto jump = frames.find(table->getOpAddress());
            if (table->numEntries() == 0 || jump == frames.end() || !tables.insert(table->getOpAddress()).second)
                continue;
            const Frames now = jump->second;
            for (ghidra::int4 j = 0; j < table->numEntries(); ++j) {
                const ghidra::Address target = table->getAddressByIndex(j);
                if (visited.count(target) == 0) frames.emplace(target, now);
            }
        }
    }

    // Adds what a jump to the function at `target` does.
    void callAndReturn(std::vector<RawOperation> &result, const ghidra::Address &address,
                       const ghidra::VarnodeData &target) const {
        using namespace ghidra;
        result.push_back({address, CPUI_CALL, false, VarnodeData(), {target}});
        // Names the result's storage, which nothing else in the function may do.
        const VarnodeData *returned = entries.jumpResult(data.getAddress(), target.getAddr());
        if (returned != nullptr) result.push_back({address, CPUI_COPY, true, *returned, {*returned}});
        result.push_back({address, CPUI_RETURN, false, VarnodeData(), {{arch.getConstantSpace(), 0, 1}}});
    }

    // Makes the jumps to other functions calls, and notes the frames of the addresses the instruction leads to.
    std::vector<RawOperation> callJumpedFunctions(std::vector<RawOperation> &operations, const ghidra::Address &address,
                                                  const ghidra::Address &next) {
        using namespace ghidra;
        std::vector<RawOperation> result;
        Frames now, skipped;
        auto known = frames.find(address);
        if (known != frames.end()) {
            now.swap(known->second);
            frames.erase(known);
        } else if (address == data.getAddress()) {
            now.push_back({{storageOf(stackPointer()), 0}});
        }
        const VarnodeData behind{next.getSpace(), next.getOffset(), uint4(next.getAddrSize())};
        constants.clear();
        bool branched = false;
        for (size_t i = 0; i < operations.size(); ++i) {
            RawOperation &op = operations[i];
            const bool conditional = op.code == CPUI_CBRANCH;
            if (conditional || op.code == CPUI_BRANCH) {
                constants.clear();
                branched = true;
            }
            if (!branched) computeConstant(op);
            if (op.code == CPUI_BRANCHIND) {
                const auto table = tableCalls.find(address);
                if (table != tableCalls.end() && table->second.isInvalid()) {
                    result.push_back({address, CPUI_CALLIND, false, VarnodeData(), {op.inputs[0]}});
                    result.push_back({address, CPUI_RETURN, false, VarnodeData(), {{arch.getConstantSpace(), 0, 1}}});
                    continue;
                }
                const Address *found = table != tableCalls.end() ? &table->second
                    : wanted ? entries.resolvedJump(data.getAddress(), address) : nullptr;
                if (found != nullptr) {
                    const uint4 size = uint4(found->getAddrSize());
                    callAndReturn(result, address, {found->getSpace(), found->getOffset(), size});
                    continue;
                }
                frames[address] = now;
            }
            if (!conditional && op.code != CPUI_BRANCH) {
                for (Frame &frame : now) update(frame, op);
                result.push_back(std::move(op));
                continue;
            }
            const VarnodeData target = op.inputs[0];
            const Address entry = target.getAddr();
            if (isConstant(target) || (conditional && entry == next)) {
                merge(skipped, now);  // The rest of the instruction runs on a condition
                result.push_back(std::move(op));
                continue;
            }
            // What follows in the instruction runs only where the jump is not made.
            if (!wanted || entry == data.getAddress() || !entries.jumpCallsFunction(entry) || !isFrameGone(now)
                || (conditional && i + 1 != operations.size())) {
                if (visited.count(entry) == 0) frames.emplace(entry, now);
                result.push_back(std::move(op));
                continue;
            }
            if (conditional) {  // A branch over the call, taken where the jump is not
                merge(skipped, now);
                const VarnodeData opposite{arch.getUniqueSpace(),
                                           arch.translate->getUniqueStart(Translate::RUNTIME_BOOLEAN_INVERT), 1};
                result.push_back({address, CPUI_BOOL_NEGATE, true, opposite, {op.inputs[1]}});
                result.push_back({address, CPUI_CBRANCH, false, VarnodeData(), {behind, opposite}});
            }
            callAndReturn(result, address, target);
        }
        // What the instruction did holds after it unless it ended in a jump or a return; what was before holds where it
        // was skipped.
        const OpCode last = result.empty() ? CPUI_COPY : result.back().code;
        if (last != CPUI_BRANCH && last != CPUI_BRANCHIND && last != CPUI_RETURN) merge(skipped, now);
        for (Frame &frame : skipped)  // Temporaries last for one instruction
            for (auto iter = frame.begin(); iter != frame.end();)
                iter = iter->first.first.getSpace()->getType() == IPTR_INTERNAL ? frame.erase(iter) : std::next(iter);
        if (!skipped.empty() && visited.count(next) == 0) frames.emplace(next, skipped);
        return result;
    }

    // Whether the instruction ends the path: what follows the call it makes, or only nops part from it, is no code the
    // call can return to.
    bool endsAfterCall(const std::vector<RawOperation> &operations, const ghidra::Address &address,
                       const ghidra::Address &next) {
        using namespace ghidra;
        bool nop = true, calls = false, branches = false;
        for (const RawOperation &op : operations) {
            if (op.code == CPUI_COPY && op.output.getAddr() == op.inputs[0].getAddr()) continue;  // mov r8,r8
            nop = false;
            if (op.code == CPUI_CALL || op.code == CPUI_CALLIND) calls = true;
            else if (op.code == CPUI_BRANCH || op.code == CPUI_CBRANCH || op.code == CPUI_BRANCHIND
                     || op.code == CPUI_RETURN) branches = true;
            else if (op.code == CPUI_LOAD && isConstant(op.inputs[1]))
                literals.insert(Address(op.inputs[0].getSpaceFromConst(), op.inputs[1].offset));
            // The first input of a call or a branch is where it goes.
            const bool goes = op.code == CPUI_CALL || op.code == CPUI_BRANCH || op.code == CPUI_CBRANCH;
            for (size_t i = goes ? 1 : 0; i < op.inputs.size(); ++i)
                if (op.inputs[i].space == address.getSpace()) literals.insert(op.inputs[i].getAddr());
        }
        if (calls) calledFrom = address;
        const bool follows = calls || (nop && !calledTo.isInvalid() && address == calledTo);
        // After a call on a condition, the path goes on where it is not made.
        calledTo = follows && !branches ? next : Address();
        if (!follows || branches || next == data.getAddress()) return false;
        if (calls && literals.count(next) != 0) return true;
        if (!entries.startsSeparateFunction(next)) return false;
        auto found = frames.find(next);
        return found != frames.end() && !found->second.empty() && !isFrameGone(found->second);
    }

    // Whether all that the table's jump goes to are other functions, with the frame gone.
    bool callsFunctions(const ghidra::JumpTable &table) const {
        const auto jump = frames.find(table.getOpAddress());
        if (!wanted || table.numEntries() == 0 || jump == frames.end() || !isFrameGone(jump->second)) return false;
        for (ghidra::int4 i = 0; i < table.numEntries(); ++i) {
            const ghidra::Address target = table.getAddressByIndex(i);
            if (target == data.getAddress() || !entries.jumpCallsFunction(target)) return false;
        }
        return true;
    }

public:
    FlowWalk(ghidra::Funcdata &function, const ghidra::Architecture &architecture, const FunctionEntries &functions,
             std::map<ghidra::Address, ghidra::Address> &calls, size_t operationLimit)
        : data(function), arch(architecture), entries(functions), tableCalls(calls),
          wanted(functions.jumpsCallFunctions()), limit(operationLimit) {}
    FlowWalk(const FlowWalk &) = delete;
    FlowWalk &operator=(const FlowWalk &) = delete;

    // It follows the stack pointer, so there must be one.
    bool changes() const {
        const ghidra::AddrSpace *stack = arch.getStackSpace();
        return stack != nullptr && stack->numSpacebase() == 1;
    }

    // Ends the walk before it follows a table of functions, or one with a target that is none of the switch's known
    // cases. A table read past its end leads into other functions, whose tables lead further on, up to the memory
    // limit.
    void checkTables() {
        const size_t known = tableCalls.size();
        for (ghidra::int4 i = checkedTables; i < data.numJumpTables(); ++i) {
            const ghidra::JumpTable &table = *data.getJumpTable(i);
            if (!callsFunctions(table)) continue;
            ghidra::Address only = table.getAddressByIndex(0);
            for (ghidra::int4 j = 1; j < table.numEntries(); ++j)
                if (table.getAddressByIndex(j) != only) only = ghidra::Address();
            tableCalls.emplace(table.getOpAddress(), only);
        }
        if (tableCalls.size() != known) throw ghidra::LowlevelError("Jumps through a table of functions");
        for (; checkedTables < data.numJumpTables(); ++checkedTables)
            if (entries.contradictsCases(data.getAddress(), *data.getJumpTable(checkedTables)))
                throw ghidra::LowlevelError("Switch has other cases");
    }

    // Changes the p-code of the instruction at `address`, which Ghidra visits now.
    void visit(std::vector<RawOperation> &operations, const ghidra::Address &address, const ghidra::Address &next) {
        using namespace ghidra;
        followed += operations.size();
        if (limit != 0 && followed > limit) throw FlowTooLarge();
        enterTables();
        visited.insert(address);
        const Override &overrides = data.getOverride();
        if (!operations.empty() && overrides.hasFlowOverride()
            && overrides.getFlowOverride(address) != Override::NONE) return;
        addStep(operations, address, next);
        if (endProbeLoop(operations, address)) steps.clear();
        operations = callJumpedFunctions(operations, address, next);
        if (!wanted || !endsAfterCall(operations, address, next)) return;
        // Ghidra drops it where it knows itself that the callee does not return.
        operations.push_back({address, CPUI_RETURN, false, VarnodeData(), {{arch.getConstantSpace(), 1, 4}}});
        halts.push_back(address);
        data.warning("Subroutine does not return", calledFrom);
    }

    // Tells Ghidra, once it has followed the flow, which returns are none: p-code has no operation for that.
    void markHalts() {
        using namespace ghidra;
        for (const Address &address : halts)
            for (auto iter = data.beginOp(address); iter != data.endOp(address); ++iter) {
                PcodeOp *op = iter->second;
                if (op->code() == CPUI_RETURN && op->getHaltType() == 0) data.opMarkHalt(op, PcodeOp::noreturn);
            }
    }
};

}  // namespace rampage
