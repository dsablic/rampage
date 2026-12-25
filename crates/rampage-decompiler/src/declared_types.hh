// Data types with a layout or a declaration of our own, in Ghidra's type factory.
#ifndef RAMPAGE_DECLARED_TYPES_HH
#define RAMPAGE_DECLARED_TYPES_HH

#include "architecture.hh"
#include <algorithm>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace rampage {

// A function type as C declares it. A plain TypeCode keeps only what the calling convention makes of a declaration: a
// structure passed by value may be a pointer there, and one returned a hidden parameter.
class DeclaredFunction : public ghidra::TypeCode {
    ghidra::PrototypePieces pieces;

public:
    DeclaredFunction(ghidra::TypeFactory *types, const ghidra::PrototypePieces &declared) : pieces(declared) {
        setPrototype(types, declared, types->getTypeVoid());
        markComplete();
    }
    ghidra::Datatype *clone() const override { return new DeclaredFunction(*this); }
    const ghidra::PrototypePieces &declaration() const { return pieces; }
};

// The declaration of a function type, null for one that Ghidra made itself.
inline const ghidra::PrototypePieces *declarationOf(const ghidra::Datatype *type) {
    const auto *function = dynamic_cast<const DeclaredFunction *>(type);
    return function == nullptr ? nullptr : &function->declaration();
}

// Ghidra sets the fields of a structure at offsets of the caller's choosing only as it decodes one from a stream. So
// that is how they are given here, their types by their place in `decoding`: findById, which looks up the types a
// stream refers to, is virtual.
class DeclaredTypes : public ghidra::TypeFactory {
    // Not among the factory's own types, where two that the calling convention makes the same would be one.
    std::vector<std::unique_ptr<DeclaredFunction>> functions;
    std::vector<ghidra::Datatype *> decoding;
    ghidra::uint8 unnamed = 0;

    ghidra::Datatype *findById(const std::string &name, ghidra::uint8 id, ghidra::int4 size) override {
        if (!decoding.empty() && name.size() > 1 && name[0] == '#') return decoding.at(std::stoul(name.substr(1)));
        return TypeFactory::findById(name, id, size);
    }

    // A type without a name gets an id of its own: Ghidra would look it up as any other without one.
    void open(ghidra::Encoder &encoder, const std::string &name, const char *kind, ghidra::int4 size) {
        encoder.openElement(ghidra::ELEM_TYPE);
        if (name.empty()) encoder.writeUnsignedInteger(ghidra::ATTRIB_ID, ++unnamed);
        else encoder.writeString(ghidra::ATTRIB_NAME, name);
        encoder.writeString(ghidra::ATTRIB_METATYPE, kind);
        encoder.writeSignedInteger(ghidra::ATTRIB_SIZE, size);
    }

    ghidra::Datatype *decode(const std::string &bytes) {
        std::istringstream input(bytes);
        ghidra::PackedDecode decoder(glb);
        decoder.ingestStream(input);
        return decodeType(decoder);
    }

public:
    explicit DeclaredTypes(ghidra::Architecture *arch) : TypeFactory(arch) {}

    static DeclaredTypes *of(const ghidra::Architecture *arch) { return static_cast<DeclaredTypes *>(arch->types); }

    // Defines the structure or union `name`, incomplete or not there so far, or one without a name. Fields have their
    // offsets, in order and apart from each other in a structure.
    ghidra::Datatype *defineAggregate(ghidra::type_metatype kind, const std::string &name,
                                      const std::vector<ghidra::TypeField> &fields, ghidra::int4 size,
                                      ghidra::int4 alignment) {
        std::ostringstream output;
        ghidra::PackedEncode encoder(output);
        open(encoder, name, kind == ghidra::TYPE_UNION ? "union" : "struct", size);
        encoder.writeSignedInteger(ghidra::ATTRIB_ALIGNMENT, alignment);
        struct Clear {
            std::vector<ghidra::Datatype *> &types;
            ~Clear() { types.clear(); }
        } clear{decoding};
        for (const ghidra::TypeField &field : fields) {
            encoder.openElement(ghidra::ELEM_FIELD);
            encoder.writeString(ghidra::ATTRIB_NAME, field.name);
            encoder.writeSignedInteger(ghidra::ATTRIB_OFFSET, field.offset);
            encoder.writeSignedInteger(ghidra::ATTRIB_ID, field.ident);
            encoder.openElement(ghidra::ELEM_TYPEREF);
            encoder.writeString(ghidra::ATTRIB_NAME, "#" + std::to_string(decoding.size()));
            encoder.closeElement(ghidra::ELEM_TYPEREF);
            encoder.closeElement(ghidra::ELEM_FIELD);
            decoding.push_back(field.type);
        }
        encoder.closeElement(ghidra::ELEM_TYPE);
        return decode(output.str());
    }

    // Defines a structure with bitfields, placed as Ghidra does, each with the number of `fields` before it.
    ghidra::Datatype *defineBitfields(const std::string &name, std::vector<ghidra::TypeField> fields,
                                      std::vector<ghidra::TypeBitField> bits) {
        for (ghidra::TypeField &field : fields) field.offset = -1;
        ghidra::TypeStruct *type = getTypeStruct(name);
        assignRawFields(type, fields, bits);
        // Ghidra completes the typedefs of what was incomplete only after it decodes a type: any.
        std::ostringstream output;
        ghidra::PackedEncode encoder(output);
        open(encoder, "", "code", 1);
        encoder.closeElement(ghidra::ELEM_TYPE);
        decode(output.str());
        return type;
    }

    // An enumeration without values as wide as the compiler's `int` and signed, as C's are. getTypeEnum's are as the
    // processor's specification says, for Ghidra's own.
    ghidra::TypeEnum *makeSignedEnum(const std::string &name) {
        if (getSizeOfInt() <= 0 || getSizeOfInt() > ghidra::int4(sizeof(ghidra::uintb)))
            throw ghidra::LowlevelError("Unsupported C enum integer size");
        std::ostringstream output;
        ghidra::PackedEncode encoder(output);
        open(encoder, name, "enum_int", getSizeOfInt());
        encoder.closeElement(ghidra::ELEM_TYPE);
        return static_cast<ghidra::TypeEnum *>(decode(output.str()));
    }

    // The type of functions declared so, the same for the same types and calling convention whatever the names.
    ghidra::Datatype *functionType(const ghidra::PrototypePieces &declared) {
        for (const auto &function : functions) {
            const ghidra::PrototypePieces &known = function->declaration();
            if (known.model == declared.model && known.outtype == declared.outtype && known.intypes == declared.intypes
                && known.firstVarArgSlot == declared.firstVarArgSlot)
                return function.get();
        }
        functions.push_back(std::make_unique<DeclaredFunction>(this, declared));
        return functions.back().get();
    }

    // Every type that has a name, by name.
    std::vector<ghidra::Datatype *> named() const {
        std::vector<ghidra::Datatype *> types;
        dependentOrder(types);
        types.erase(std::remove_if(types.begin(), types.end(),
                                   [](const ghidra::Datatype *type) { return type->getName().empty(); }),
                    types.end());
        std::sort(types.begin(), types.end(), [](const ghidra::Datatype *left, const ghidra::Datatype *right) {
            int order = left->getName().compare(right->getName());
            return order != 0 ? order < 0 : left->getId() < right->getId();
        });
        return types;
    }
};

} // namespace rampage
#endif
