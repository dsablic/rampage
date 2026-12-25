#include "../../src/shim.cc"
#include "coreaction.hh"

#include <cassert>
#include <cstdio>
#include <memory>

namespace {
struct CallerInstruction {
    uint32_t word;
    const char *assembly;
};

const CallerInstruction callerInstructions[] = {
    {0xa9bf7bfdu, "stpx29,x30,[sp,#-16]!"},
    {0x910003fdu, "movx29,sp"},
    {0x13001c00u, "sxtbw0,w0"},
    {0x13003c21u, "sxthw1,w1"},
    {0x940003fcu, "bl_narrow_return_char"},
    {0x13001c00u, "sxtbw0,w0"},
    {0xa8c17bfdu, "ldpx29,x30,[sp],#16"},
    {0xd65f03c0u, "ret"},
};

struct CloseHandle {
    void operator()(Handle *handle) const { rampage_decomp_close(handle); }
};
using OwnedHandle = std::unique_ptr<Handle, CloseHandle>;

OwnedHandle open(const char *specs, const char *language,
    const std::vector<uint8_t> &code = {0xc0, 0x03, 0x5f, 0xd6}) {
    const uint64_t bases[] = {0x1000}, sizes[] = {code.size()};
    const uint8_t *bytes[] = {code.data()};
    const size_t lengths[] = {code.size()};
    const uint8_t readable[] = {1}, writable[] = {0}, executable[] = {1};
    OwnedHandle handle(static_cast<Handle *>(rampage_decomp_open(specs, language, 1,
        bases, bytes, lengths, sizes, readable, executable, writable)));
    assert(handle != nullptr && rampage_decomp_error(handle.get()) == nullptr);
    return handle;
}

Funcdata *prepare(Handle &handle, const char *prototype) {
    Address address(handle.arch->getDefaultCodeSpace(), 0x1000);
    Funcdata *function = handle.arch->symboltab->getGlobalScope()->addFunction(address, "gate")->getFunction();
    PrototypePieces pieces;
    std::istringstream declaration(prototype);
    parse_protopieces(pieces, declaration, handle.arch);
    function->getFuncProto().setPieces(pieces);
    return function;
}

void checkLockedInputs(Handle &handle, bool apple) {
    Funcdata *function = prepare(handle,
        "uint8 gate(int1 a, uint1 b, int2 c, uint2 d, int4 word, uint8 wide, int8 g, int8 h, int1 i, int2 j);");
    function->followFlow(function->getAddress(),
        Address(handle.arch->getDefaultCodeSpace(), handle.arch->getDefaultCodeSpace()->getHighest()));
    rampage::NameRegisters action("base");
    action.apply(*function);
    int signExtensions = 0, zeroExtensions = 0;
    for (OpCode opcode : {CPUI_INT_SEXT, CPUI_INT_ZEXT}) {
        for (auto iter = function->beginOpAlive(); iter != function->endOpAlive(); ++iter) {
            PcodeOp *op = *iter;
            if (op->isDead() || op->code() != opcode) continue;
            assert(op->getOut()->getSize() == (apple ? 4 : 8));
            assert(op->getOut()->getAddr() == op->getIn(0)->getAddr());
            int parameter = -1;
            for (int index = 0; index < 6; ++index) {
                if (op->getIn(0)->getAddr() == function->getFuncProto().getParam(index)->getAddress())
                    parameter = index;
            }
            assert(parameter >= 0 && parameter < (apple ? 4 : 5));
            assert(opcode == (apple && (parameter == 0 || parameter == 2) ? CPUI_INT_SEXT : CPUI_INT_ZEXT));
            if (opcode == CPUI_INT_SEXT) ++signExtensions;
            else ++zeroExtensions;
        }
    }
    assert(signExtensions == (apple ? 2 : 0));
    assert(zeroExtensions == (apple ? 2 : 5));
}

void checkUnknownUpperBits(Handle &handle) {
    Funcdata *function = prepare(handle, "uint8 gate(int1 value);");
    char *code = rampage_decomp_function(&handle, 0x1000, "gate", 0);
    if (code == nullptr) fprintf(stderr, "%s\n", rampage_decomp_error(&handle));
    assert(code != nullptr);
    printf("Full-X read with a narrow input (upper 32 bits are not guaranteed):\n%s\n", code);
    free(code);
    const VarnodeData &x0 = handle.arch->translate->getRegister("x0");
    Address upper = x0.getAddr() + 4;
    bool unknownUpper = false;
    for (auto iter = function->beginDef(Varnode::input); iter != function->endDef(Varnode::input); ++iter) {
        Varnode *input = *iter;
        if (input->isLockedInput() || input->getSpace() != upper.getSpace()) continue;
        uintb begin = input->getOffset();
        if (begin > upper.getOffset()) continue;
        uintb relative = upper.getOffset() - begin;
        if (relative <= (uintb)input->getSize() && (uintb)input->getSize() - relative >= 4)
            unknownUpper = true;
    }
    assert(unknownUpper);
}

void checkCallSide(Handle &handle) {
    Funcdata *function = prepare(handle, "int4 gate(int4 first, int4 second);");
    function->followFlow(function->getAddress(),
        Address(handle.arch->getDefaultCodeSpace(), handle.arch->getDefaultCodeSpace()->getHighest()));
    assert(function->numCalls() == 1);
    FuncCallSpecs *call = function->getCallSpecs(0);
    assert(call->getEntryAddress() == Address(handle.arch->getDefaultCodeSpace(), 0x2000));
    call->setInternal(handle.arch->defaultfp, handle.arch->types->getTypeVoid());
    PrototypePieces pieces;
    std::istringstream declaration("uint1 narrow_return_char(int1 first, int2 second);");
    parse_protopieces(pieces, declaration, handle.arch);
    call->setPieces(pieces);
    ActionFuncLink action("base");
    action.apply(*function);
    PcodeOp *op = call->getOp();
    assert(op->numInput() == 4);
    assert(op->getIn(1)->getSize() == 1 && op->getIn(2)->getSize() == 2);
    assert(op->getIn(3)->isSpacebasePlaceholder());
    assert(op->getOut()->getSize() == 1);
    bool legacyReturnExtension = false;
    for (auto iter = function->beginOpAlive(); iter != function->endOpAlive(); ++iter) {
        PcodeOp *extension = *iter;
        if (extension->code() == CPUI_INT_ZEXT && extension->getIn(0)->getSize() == 1 &&
            extension->getOut()->getSize() == 8)
            legacyReturnExtension = true;
    }
    assert(legacyReturnExtension);
}

std::vector<ParameterPieces> allocate(Architecture &arch, ProtoModel &model,
    const std::vector<Datatype *> &inputs, int firstVarArg) {
    PrototypePieces pieces;
    pieces.model = &model;
    pieces.outtype = arch.types->getBase(4, TYPE_INT);
    pieces.intypes = inputs;
    pieces.firstVarArgSlot = firstVarArg;
    std::vector<ParameterPieces> result;
    model.assignParameterStorage(pieces, result, false);
    return result;
}

void checkPackingAndPromotions(Architecture &arch, ProtoModel &model) {
    Datatype *byte = arch.types->getBase(1, TYPE_INT);
    Datatype *half = arch.types->getBase(2, TYPE_INT);
    Datatype *word = arch.types->getBase(4, TYPE_INT);
    Datatype *wide = arch.types->getBase(8, TYPE_INT);
    std::vector<Datatype *> fixed(8, wide);
    fixed.insert(fixed.end(), {byte, half});
    auto result = allocate(arch, model, fixed, -1);
    assert(result[9].addr == Address(arch.getStackSpace(), 0) && result[9].type == byte);
    assert(result[10].addr == Address(arch.getStackSpace(), 2) && result[10].type == half);
    result = allocate(arch, model, {byte, word, word}, 1);
    assert(result[1].addr == arch.translate->getRegister("x0").getAddr() && result[1].type == byte);
    assert(result[2].addr == Address(arch.getStackSpace(), 0) && result[2].type == word);
    assert(result[3].addr == Address(arch.getStackSpace(), 8) && result[3].type == word);
}
}

int main(int argc, char **argv) try {
    assert(argc == 2);
    if (std::string(argv[1]) == "--caller-assembly") {
        for (const CallerInstruction &instruction : callerInstructions) puts(instruction.assembly);
        return 0;
    }
    auto apple = open(argv[1], "AARCH64:LE:64:v8A:apple");
    checkPackingAndPromotions(*apple->arch, *apple->arch->defaultfp);
    {
        ProtoModel clone("apple_narrow_clone", *apple->arch->defaultfp);
        checkPackingAndPromotions(*apple->arch, clone);
    }
    checkLockedInputs(*apple, true);
    apple.reset();
    auto upper = open(argv[1], "AARCH64:LE:64:v8A:apple", {0x00, 0xfc, 0x60, 0xd3, 0xc0, 0x03, 0x5f, 0xd6});
    checkUnknownUpperBits(*upper);
    upper.reset();
    std::vector<uint8_t> callerCode;
    for (const CallerInstruction &instruction : callerInstructions) {
        for (int shift : {0, 8, 16, 24})
            callerCode.push_back(static_cast<uint8_t>(instruction.word >> shift));
    }
    auto caller = open(argv[1], "AARCH64:LE:64:v8A:apple", callerCode);
    checkCallSide(*caller);
    caller.reset();
    auto generic = open(argv[1], "AARCH64:LE:64:v8A:default");
    checkLockedInputs(*generic, false);
    puts("Narrow input extension window, unknown upper bits, legacy defaults, packing and promotions passed");
} catch (const LowlevelError &error) {
    fprintf(stderr, "%s\n", error.explain.c_str());
    return 1;
}
