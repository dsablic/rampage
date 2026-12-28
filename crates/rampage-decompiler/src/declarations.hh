// C declarations, read into Ghidra's data types. Ghidra has a parser of its own (grammar.cc), but it takes the name of
// a type for nothing else (a member `String` beside a type `String`), has no packing, gives enumerations another size
// than the compiler does, and does not check literals, bounds or sizes.
#ifndef RAMPAGE_DECLARATIONS_HH
#define RAMPAGE_DECLARATIONS_HH

#include "declared_types.hh"
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <set>

namespace rampage {

constexpr ghidra::uintb maxTypeSize = 1024 * 1024;
constexpr ghidra::uintb maxArrayLength = 65536;

// One declared name with its type.
struct Declaration {
    enum Storage { typedefStorage = 1, externStorage = 2, otherStorage = 4 };
    struct Part {
        enum Kind { pointer, array, function } kind;
        ghidra::int4 length;
        // Of a function's parameters.
        std::vector<ghidra::Datatype *> types;
        std::vector<std::string> names;
        bool variadic;
    };

    ghidra::Datatype *base = nullptr;
    std::string name;
    std::string model;
    unsigned storage = 0;
    // What the name is, from the name outwards: for `*x[2]` an array, then a pointer.
    std::vector<Part> parts;
};

class DeclarationParser {
    using Datatype = ghidra::Datatype;
    struct Token {
        enum Kind { end, word, number, symbol } kind;
        std::string text;
        ghidra::uintb value;
    };

    ghidra::Architecture *arch;
    DeclaredTypes *types;
    std::vector<Token> tokens;
    size_t next = 0;
    size_t depth = 0;
    // Type libraries: C's own rules for enumerations and tags, limits, and packing (0 for none).
    bool library;
    ghidra::int4 packing;
    std::vector<Datatype *> aggregates;

    [[noreturn]] void fail(const std::string &message) const {
        const Token &at = tokens[std::min(next, tokens.size() - 1)];
        throw ghidra::ParseError(message + (at.kind == Token::end ? " at the end" : " at `" + at.text + "`"));
    }

    void tokenize(const std::string &text) {
        auto character = [&](size_t i) { return i < text.size() ? text[i] : '\0'; };
        auto part = [&](size_t i) {
            return std::isalnum(static_cast<unsigned char>(character(i))) || character(i) == '_';
        };
        for (size_t i = 0; i < text.size();) {
            size_t start = i;
            char first = text[i];
            if (first == ' ' || (first >= '\t' && first <= '\r')) {
                ++i;
            } else if (first == '/' && character(i + 1) == '/') {
                while (i < text.size() && text[i] != '\n') ++i;
            } else if (first == '/' && character(i + 1) == '*') {
                size_t close = text.find("*/", i + 2);
                if (close == std::string::npos) throw ghidra::ParseError("Unterminated comment");
                i = close + 2;
            } else if (std::isdigit(static_cast<unsigned char>(first)) || first == '-') {
                for (++i; part(i); ++i) {}
                std::string digits = text.substr(start, i - start);
                char *close = nullptr;
                errno = 0;
                long long value = std::strtoll(digits.c_str(), &close, 0);
                if (errno == ERANGE)
                    throw ghidra::ParseError("Integer literal is outside the supported signed 64-bit range: " + digits);
                if (digits == "-" || *close != '\0')
                    throw ghidra::ParseError("Unsupported integer literal suffix or syntax: " + digits);
                tokens.push_back({Token::number, digits, ghidra::uintb(value)});
            } else if (part(i)) {
                while (part(i)) ++i;
                tokens.push_back({Token::word, text.substr(start, i - start), 0});
            } else if (first == '\'') {
                bool escaped = character(i + 1) == '\\';
                i += escaped ? 4 : 3;
                if (i > text.size() || text[i - 1] != '\'') throw ghidra::ParseError("Unsupported character literal");
                char value = text[i - 2];
                if (escaped) {
                    static const std::string letters = "n0abtvfr";
                    static const char meanings[] = {10, 0, 7, 8, 9, 11, 12, 13};
                    size_t letter = letters.find(value);
                    if (letter != std::string::npos) value = meanings[letter];
                }
                tokens.push_back({Token::number, text.substr(start, i - start), ghidra::uintb(value)});
            } else {
                i += text.compare(i, 3, "...") == 0 ? 3 : text.compare(i, 2, "::") == 0 ? 2 : 1;
                std::string symbol = text.substr(start, i - start);
                if (symbol.size() == 1 && std::string("*,()[]{};=:").find(first) == std::string::npos)
                    throw ghidra::ParseError("Unexpected character in a declaration");
                tokens.push_back({Token::symbol, symbol, 0});
            }
        }
        tokens.push_back({Token::end, "", 0});
    }

    bool at(const char *text) const { return tokens[next].kind != Token::end && tokens[next].text == text; }
    bool accept(const char *text) {
        if (!at(text)) return false;
        ++next;
        return true;
    }
    void expect(const char *text) {
        if (!accept(text)) fail(std::string("Expected `") + text + "`");
    }
    ghidra::uintb number() {
        if (tokens[next].kind != Token::number) fail("Expected a number");
        return tokens[next++].value;
    }

    static bool qualifier(const std::string &word) {
        return word == "const" || word == "volatile" || word == "restrict";
    }
    static unsigned storageClass(const std::string &word) {
        if (word == "typedef") return Declaration::typedefStorage;
        if (word == "extern") return Declaration::externStorage;
        return word == "static" || word == "auto" || word == "register" ? Declaration::otherStorage : 0;
    }
    static bool tagKeyword(const std::string &word) { return word == "struct" || word == "union" || word == "enum"; }

    // A word that can name what is declared; the name of a type can.
    bool atIdentifier() const {
        const Token &token = tokens[next];
        return token.kind == Token::word && !qualifier(token.text) && storageClass(token.text) == 0
            && !tagKeyword(token.text) && token.text != "inline"
            && (types->findByName(token.text) != nullptr || !arch->hasModel(token.text));
    }
    std::string identifier() {
        if (!atIdentifier()) fail("Expected a name");
        return tokens[next++].text;
    }

    // Nested declarators, parameters and aggregates.
    struct Nested {
        DeclarationParser &parser;
        explicit Nested(DeclarationParser &p) : parser(p) {
            if (++parser.depth > 64) throw ghidra::ParseError("Declaration nesting exceeds 64");
        }
        ~Nested() { --parser.depth; }
    };

    Declaration specifiers(bool field) {
        Declaration result;
        std::set<std::string> qualifiers;
        size_t first = next;
        for (;; ++next) {
            const Token &token = tokens[next];
            if (token.kind != Token::word) break;
            if (qualifier(token.text)) {
                qualifiers.insert(token.text);
            } else if (unsigned storage = field ? 0 : storageClass(token.text)) {
                if (result.storage != 0 && (result.storage != storage || storage == Declaration::otherStorage))
                    fail("Multiple storage specifiers");
                result.storage = storage;
            } else if (!field && token.text == "inline") {
            } else if (tagKeyword(token.text)) {
                if (result.base != nullptr) fail("Multiple type specifiers");
                result.base = tagged();
                --next;
            } else if (Datatype *type = types->findByName(token.text)) {
                // After a type, the name of what is declared.
                if (result.base != nullptr) break;
                result.base = type;
            } else if (arch->hasModel(token.text)) {
                if (!result.model.empty() && result.model != token.text) fail("Multiple parameter models");
                result.model = token.text;
            } else {
                break;
            }
        }
        if (result.base == nullptr && next == first && tokens[next].text.compare(0, 8, "astruct_") == 0)
            fail("Expected a known type (this one stands in decompiled C for what one function accesses: use `void *`, "
                 "or define a type with declare_types)");
        if (result.base == nullptr) fail(next == first ? "Expected a known type" : "Expected a type");
        if (qualifiers.size() > 1) fail("Multiple type qualifiers");
        return result;
    }

    // `declaration` with its name, parameters, bounds and pointers. An abstract one may lack the name.
    void declarator(Declaration &declaration, bool abstract) {
        Nested nested(*this);
        size_t pointers = 0;
        while (accept("*")) {
            if (++pointers > 64) fail("Declaration nesting exceeds 64");
            while (tokens[next].kind == Token::word && qualifier(tokens[next].text)) ++next;
        }
        bool named = true;
        if (accept("(")) {
            declarator(declaration, abstract);
            expect(")");
        } else if (!abstract || atIdentifier()) {
            declaration.name = identifier();
            while (accept("::")) declaration.name += "::" + identifier();
        } else {
            named = false;
            if (pointers == 0) fail("Expected a declarator");
        }
        while (named) {
            if (accept("[")) {
                while (tokens[next].kind == Token::word && qualifier(tokens[next].text)) ++next;
                ghidra::uintb length = number();
                if (length == 0 || length > maxArrayLength) fail("Array bound must be in 1..65536");
                expect("]");
                declaration.parts.push_back({Declaration::Part::array, ghidra::int4(length), {}, {}, false});
            } else if (accept("(")) {
                declaration.parts.push_back(parameters());
            } else {
                break;
            }
        }
        declaration.parts.insert(declaration.parts.end(), pointers,
                                 Declaration::Part{Declaration::Part::pointer, 0, {}, {}, false});
    }

    Declaration parameterDeclaration() {
        Declaration parameter = specifiers(false);
        if (!at(",") && !at(")") && tokens[next].kind != Token::end) declarator(parameter, true);
        return parameter;
    }

    // Behind the opening parenthesis.
    Declaration::Part parameters() {
        Declaration::Part function{Declaration::Part::function, 0, {}, {}, false};
        bool nothing = false;
        do {
            if (!function.types.empty() && accept("...")) {
                function.variadic = true;
                break;
            }
            Declaration parameter = parameterDeclaration();
            Datatype *type = build(parameter);
            if (nothing || (type->getMetatype() == ghidra::TYPE_VOID && !function.types.empty()))
                fail("`void` with other parameters");
            if (type->getMetatype() == ghidra::TYPE_VOID) {
                nothing = true;
                continue;
            }
            if (type->getMetatype() == ghidra::TYPE_ARRAY)
                fail("Array parameters require an explicit pointer declaration");
            function.types.push_back(type);
            function.names.push_back(parameter.name);
        } while (accept(","));
        expect(")");
        return function;
    }

    Datatype *tagged() {
        Nested nested(*this);
        std::string keyword = tokens[next++].text;
        std::string tag;
        if (tokens[next].kind == Token::word) tag = tokens[next++].text;
        if (accept("{")) return keyword == "enum" ? enumeration(tag) : aggregate(keyword == "union", tag);
        if (tag.empty()) fail("Expected a tag or a body");
        Datatype *type = types->findByName(tag);
        if (library && type == nullptr && keyword != "enum") {
            if (keyword == "union") type = types->getTypeUnion(tag);
            else type = types->getTypeStruct(tag);
        }
        if (library && type != nullptr && type->getTypedef() != nullptr)
            fail("A typedef alias cannot be used as a " + keyword + " tag: " + tag);
        bool matches = type != nullptr
            && (keyword == "enum" ? type->isEnumType()
                    : type->getMetatype() == (keyword == "union" ? ghidra::TYPE_UNION : ghidra::TYPE_STRUCT));
        if (!matches) fail("Not the tag of a known " + keyword + ": " + tag);
        return type;
    }

    void requireUndefined(const std::string &tag, bool incomplete) const {
        Datatype *prior = library && !tag.empty() ? types->findByName(tag) : nullptr;
        if (prior != nullptr && !(incomplete && prior->isIncomplete() && prior->getTypedef() == nullptr))
            fail("Duplicate type name: " + tag);
    }

    Datatype *aggregate(bool isUnion, const std::string &tag) {
        std::vector<ghidra::TypeField> fields;
        std::vector<ghidra::TypeBitField> bits;
        std::set<std::string> names;
        ghidra::uintb size = 0;
        ghidra::uintb alignment = 1;
        do {
            const Declaration shared = specifiers(true);
            do {
                Declaration field = shared;
                declarator(field, false);
                if (library && at(":")) fail("Type libraries do not support bitfields");
                if (library && fields.size() == 256) fail("Type library field limit exceeded (256)");
                if (library && !names.insert(field.name).second) fail("Aggregate fields require distinct names");
                Datatype *type = build(field);
                if (accept(":")) {
                    ghidra::uintb width = number();
                    if (width == 0 || width > ghidra::uintb(type->getSize()) * 8) fail("Unsupported bitfield width");
                    if (!isUnion) {
                        bits.emplace_back(int(fields.size()), int(width),
                                          arch->getDefaultDataSpace()->isBigEndian(), field.name, type);
                        continue;
                    }
                }
                if (type->isIncomplete() || type->getSize() <= 0 || ghidra::uintb(type->getSize()) > maxTypeSize
                    || type->getMetatype() == ghidra::TYPE_CODE || type->getMetatype() == ghidra::TYPE_VOID)
                    fail("Aggregate fields require complete sized data types");
                ghidra::uintb align = std::max<ghidra::int4>(1, type->getAlignment());
                if (packing != 0) align = std::min<ghidra::uintb>(align, packing);
                alignment = std::max(alignment, align);
                if (isUnion) {
                    fields.emplace_back(int(fields.size()), 0, field.name, type);
                    size = std::max<ghidra::uintb>(size, type->getSize());
                } else {
                    ghidra::uintb offset = (size + align - 1) / align * align;
                    fields.emplace_back(int(offset), int(offset), field.name, type);
                    size = offset + (packing != 0 ? type->getSize() : type->getAlignSize());
                }
                if (size > maxTypeSize) fail("Aggregate type size limit exceeded (1 MiB)");
            } while (accept(","));
            expect(";");
        } while (!accept("}"));
        size = (size + alignment - 1) / alignment * alignment;
        if (size > maxTypeSize) fail("Aggregate type size limit exceeded (1 MiB)");
        requireUndefined(tag, true);
        // Refuses the name of another type.
        if (!tag.empty() && isUnion) types->getTypeUnion(tag);
        else if (!tag.empty()) types->getTypeStruct(tag);
        Datatype *type = bits.empty()
            ? types->defineAggregate(isUnion ? ghidra::TYPE_UNION : ghidra::TYPE_STRUCT, tag, fields,
                                     ghidra::int4(size), ghidra::int4(alignment))
            : types->defineBitfields(tag, fields, bits);
        aggregates.push_back(type);
        return type;
    }

    Datatype *enumeration(const std::string &tag) {
        std::vector<std::string> names;
        std::vector<ghidra::uintb> values;
        std::vector<bool> assigned;
        do {
            if (at("}")) break;
            names.push_back(identifier());
            assigned.push_back(accept("="));
            values.push_back(assigned.back() ? number() : 0);
        } while (accept(","));
        expect("}");
        if (names.empty()) fail("Expected an enumerator");
        requireUndefined(tag, false);
        ghidra::TypeEnum *type = library ? types->makeSignedEnum(tag) : types->getTypeEnum(tag);
        if (library) {
            if (names.size() > 256) fail("Type library enum limit exceeded (256)");
            if (std::set<std::string>(names.begin(), names.end()).size() != names.size())
                fail("Enum entries require distinct names");
            // Ghidra numbers the entries without a value after the largest one, C each after the one before it.
            ghidra::intb largest = ghidra::intb(~ghidra::uintb(0) >> (65 - type->getSize() * 8));
            ghidra::uintb value = 0;
            for (size_t i = 0; i < names.size(); ++i, ++value) {
                if (assigned[i]) value = values[i];
                if (ghidra::intb(value) > largest || ghidra::intb(value) < -largest - 1)
                    fail("C enum value is outside the selected compiler's signed int range");
                values[i] = value;
                assigned[i] = true;
            }
        }
        std::map<ghidra::uintb, std::string> named;
        ghidra::TypeEnum::assignValues(named, names, values, assigned, type);
        types->setEnumValues(named, type);
        return type;
    }

    ghidra::ProtoModel *model(const Declaration &declaration) const {
        ghidra::ProtoModel *found = declaration.model.empty() ? nullptr : arch->getModel(declaration.model);
        return found == nullptr ? arch->defaultfp : found;
    }

    Datatype *build(const Declaration &declaration, size_t outer) const {
        Datatype *type = declaration.base;
        for (size_t i = declaration.parts.size(); i > outer; --i) {
            const Declaration::Part &part = declaration.parts[i - 1];
            if (part.kind == Declaration::Part::pointer) {
                ghidra::AddrSpace *data = arch->getDefaultDataSpace();
                type = types->getTypePointer(data->getAddrSize(), type, data->getWordSize());
            } else if (part.kind == Declaration::Part::array) {
                if (type->isIncomplete() || type->getMetatype() == ghidra::TYPE_CODE
                    || type->getMetatype() == ghidra::TYPE_VOID || type->getAlignSize() <= 0)
                    fail("Array elements require complete object types");
                if (ghidra::uintb(part.length) * ghidra::uintb(type->getAlignSize()) > maxTypeSize)
                    fail("Array type size limit exceeded (1 MiB)");
                type = types->getTypeArray(part.length, type);
            } else {
                type = types->functionType(pieces(declaration, part, type));
            }
        }
        return type;
    }

    ghidra::PrototypePieces pieces(const Declaration &declaration, const Declaration::Part &function,
                                   Datatype *result) const {
        ghidra::PrototypePieces pieces;
        pieces.model = model(declaration);
        pieces.outtype = result;
        pieces.intypes = function.types;
        pieces.innames = function.names;
        pieces.firstVarArgSlot = function.variadic ? ghidra::int4(function.types.size()) : -1;
        return pieces;
    }

    void finish() const {
        if (tokens[next].kind != Token::end) fail("Unexpected text after the declaration");
    }

public:
    DeclarationParser(ghidra::Architecture *architecture, const std::string &text)
        : arch(architecture), types(DeclaredTypes::of(architecture)), library(false), packing(0) {
        tokenize(text);
    }
    DeclarationParser(ghidra::Architecture *architecture, const std::string &text, ghidra::int4 libraryPacking)
        : arch(architecture), types(DeclaredTypes::of(architecture)), library(true), packing(libraryPacking) {
        tokenize(text);
    }

    // The text as one declaration, of several names or, for a structure, union or enumeration, of none.
    std::vector<Declaration> declaration() {
        const Declaration shared = specifiers(false);
        std::vector<Declaration> result;
        if (at(";")) {
            result.push_back(shared);
        } else {
            do {
                result.push_back(shared);
                declarator(result.back(), false);
            } while (accept(","));
        }
        expect(";");
        finish();
        return result;
    }

    // The text as a parameter: a type, and a name or none.
    Declaration parameter() {
        Declaration result = parameterDeclaration();
        finish();
        return result;
    }

    Datatype *build(const Declaration &declaration) const { return build(declaration, 0); }

    // The prototype `declaration` gives a function.
    ghidra::PrototypePieces prototype(const Declaration &declaration) const {
        if (declaration.parts.empty() || declaration.parts[0].kind != Declaration::Part::function)
            fail("Expected a function prototype");
        ghidra::PrototypePieces result = pieces(declaration, declaration.parts[0], build(declaration, 1));
        result.name = declaration.name;
        return result;
    }

    // The structures and unions defined so far.
    const std::vector<Datatype *> &definedAggregates() const { return aggregates; }
};

// The type and name of `text`, `struct State *state`.
inline ghidra::Datatype *declaredType(ghidra::Architecture *arch, const std::string &text, std::string &name) {
    DeclarationParser parser(arch, text);
    Declaration declaration = parser.parameter();
    name = declaration.name;
    return parser.build(declaration);
}

inline Declaration onlyDeclaration(DeclarationParser &parser) {
    std::vector<Declaration> declarations = parser.declaration();
    if (declarations.size() != 1) throw ghidra::ParseError("Parsed multiple declarations");
    return declarations[0];
}

inline ghidra::PrototypePieces declaredPrototype(ghidra::Architecture *arch, const std::string &text) {
    DeclarationParser parser(arch, text);
    return parser.prototype(onlyDeclaration(parser));
}

// Adds the type or the external function that `text` declares.
inline void declare(ghidra::Architecture *arch, const std::string &text) {
    DeclarationParser parser(arch, text);
    Declaration declaration = onlyDeclaration(parser);
    if (declaration.storage == Declaration::externStorage) {
        arch->setPrototype(parser.prototype(declaration));
    } else if (declaration.storage == Declaration::typedefStorage) {
        if (declaration.name.empty()) throw ghidra::ParseError("Missing identifier for typedef");
        ghidra::Datatype *type = parser.build(declaration);
        ghidra::Datatype *existing = arch->types->findByName(declaration.name);
        if (type->getMetatype() != ghidra::TYPE_STRUCT) {
            arch->types->getTypedef(type, declaration.name, 0, 0);
        } else if (existing == nullptr || existing == type) {
            arch->types->setName(type, declaration.name);
        } else {
            throw ghidra::LowlevelError("Cannot rename a type over an existing name: " + declaration.name);
        }
    } else if (declaration.base->getMetatype() != ghidra::TYPE_STRUCT
               && declaration.base->getMetatype() != ghidra::TYPE_UNION && !declaration.base->isEnumType()) {
        throw ghidra::LowlevelError("Expected a type or an external function");
    }
}

} // namespace rampage
#endif
