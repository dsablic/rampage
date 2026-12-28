// The conventions of an operating system's calls, as prototype models: which registers the kernel reads, returns its
// result in and destroys. The instruction itself says nothing of them, and the compiler specifications have at most a
// model for 64-bit x86.
#ifndef RAMPAGE_SYSTEM_CALLS_HH
#define RAMPAGE_SYSTEM_CALLS_HH

#include "architecture.hh"
#include <algorithm>
#include <memory>
#include <sstream>

namespace rampage {

struct SystemCallRegisters {
    std::string number;
    std::vector<std::string> arguments;
    std::string result;
    // The registers the kernel destroys, apart from the result's and the error flag's.
    std::vector<std::string> clobbered;
    // Set if the call failed; empty where the result says so.
    std::string error;
    // Where the arguments behind those in registers lie, from the stack pointer; 0 if none do.
    int stack = 0;
};

namespace system_calls_detail {

// The parts of `space` outside `changed`, as elements of an <unaffected>.
inline void unaffected(std::ostream &xml, const ghidra::AddrSpace *space, std::vector<ghidra::VarnodeData> changed) {
    using namespace ghidra;
    std::sort(changed.begin(), changed.end(),
              [](const VarnodeData &a, const VarnodeData &b) { return a.offset < b.offset; });
    // Behind the last register of any processor.
    constexpr uintb limit = 0x1000000;
    uintb from = 0;
    const auto range = [&](uintb to) {
        if (from < to)
            xml << "<varnode space=\"" << space->getName() << "\" offset=\"" << from << "\" size=\"" << to - from
                << "\"/>";
    };
    for (const VarnodeData &item : changed) {
        range(item.offset);
        from = std::max(from, item.offset + item.size);
    }
    range(limit);
}

} // namespace system_calls_detail

// Adds the model of calls with at most `most` arguments unless that is 0, the first of them the number if `numbered`.
inline ghidra::ProtoModel *systemCallModel(ghidra::Architecture &arch, const SystemCallRegisters &registers,
                                           uint32_t most, bool numbered) {
    using namespace ghidra;
    const std::string name = "__system_call" + std::to_string(most) + (numbered ? "_number" : "");
    const Translate *translate = arch.translate;
    const VarnodeData result = translate->getRegister(registers.result);
    std::ostringstream xml;
    xml << "<prototype name=\"" << name << "\" extrapop=\"0\" stackshift=\"0\"><input>";
    const auto place = [&](const std::string &argument) {
        xml << "<pentry minsize=\"1\" maxsize=\"" << translate->getRegister(argument).size << "\"><register name=\""
            << argument << "\"/></pentry>";
    };
    std::vector<std::string> places = registers.arguments;
    if (numbered) places.insert(places.begin(), registers.number);
    const uint32_t behind = most > places.size() ? most - uint32_t(places.size()) : most == 0 ? 16 : 0;
    if (most != 0 && most < places.size()) places.resize(most);
    for (const std::string &argument : places) place(argument);
    if (registers.stack != 0 && behind != 0)
        xml << "<pentry minsize=\"1\" maxsize=\"" << behind * result.size << "\" align=\"" << result.size
            << "\"><addr offset=\"" << registers.stack << "\" space=\"stack\"/></pentry>";
    xml << "</input><output><pentry minsize=\"1\" maxsize=\"" << result.size << "\"><register name=\""
        << registers.result << "\"/></pentry></output><killedbycall><register name=\"" << registers.result << "\"/>";
    std::vector<VarnodeData> changed{result};
    std::vector<std::string> clobbered = registers.clobbered;
    if (!registers.error.empty()) clobbered.push_back(registers.error);
    for (const std::string &item : clobbered) {
        xml << "<register name=\"" << item << "\"/>";
        changed.push_back(translate->getRegister(item));
    }
    xml << "</killedbycall><unaffected>";
    system_calls_detail::unaffected(xml, result.space, changed);
    xml << "</unaffected></prototype>";
    std::istringstream source(xml.str());
    DocumentStorage store;
    XmlDecode decoder(&arch, store.parseDocument(source)->getRoot());
    auto model = std::make_unique<ProtoModel>(&arch);
    model->decode(decoder);
    if (arch.getModel(name) != nullptr) throw LowlevelError("Duplicate model of system calls");
    return arch.protoModels[name] = model.release();
}

} // namespace rampage

#endif
