use rampage_loaders::{Binary, objc};
use rampage_swift_demangle::{DemangleOptions, demangle_runtime_name};
use serde::Serialize;
use std::fmt::{self, Write};

struct BoundedName(String);

impl Write for BoundedName {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.0.len().saturating_add(text.len()) > 4096 {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

pub fn demangle(name: &str) -> Option<String> {
    if name.len() > 4096 {
        return None;
    }
    // Microsoft Visual C++ names begin with '?'; the Itanium and Rust demanglers reject them outright.
    if name.starts_with('?') {
        return demangle_msvc(name);
    }
    // Swift (`$s`, `_$s`, `$e`, `_$e`, and Swift 4's `$S`, `_$S` and `_T0`), in the short form
    // `swift-demangle --simplified` prints. Neither these prefixes nor the old Swift `_T` mangling (left as it
    // is) read as Itanium or Rust prefixes below, and no Itanium or Rust name carries a Swift prefix.
    if rampage_swift_demangle::is_swift_symbol(name.as_bytes()) {
        return rampage_swift_demangle::demangle(name);
    }
    // A Swift class's Objective-C methods: `-[_TtC4main3Foo bar:]` reads `-[main.Foo bar:]`.
    if let Some(method) = objc::method_name_with(name, objc::swift_runtime_name) {
        return Some(method).filter(|method| method.len() <= 4096);
    }
    let normalized = name.strip_prefix("__Z").map(|tail| format!("_Z{tail}"));
    let name = normalized.as_deref().unwrap_or(name);
    // The Itanium demangler also parses bare type encodings, so a C function named `f`, `i` or `v` would read as
    // `float`, `int` or `void`: only names with a mangling prefix are demangled.
    if !is_mangled(name) {
        return None;
    }
    let mut output = BoundedName(String::new());
    if let Ok(symbol) = rustc_demangle::try_demangle(name) {
        write!(output, "{symbol:#}").ok()?;
    } else {
        cpp_demangle::Symbol::new(name).ok()?.structured_demangle(&mut output, &Default::default()).ok()?;
    }
    Some(output.0)
}

/// The full Swift demangling (modules, types, argument types; what `swift-demangle` prints) of a Swift name, for
/// where the simplified form [`demangle`] gives is ambiguous; also of the Objective-C method name of a Swift class.
/// `None` for any other name.
pub fn demangle_swift_full(name: &str) -> Option<String> {
    if name.len() > 4096 {
        return None;
    }
    if !rampage_swift_demangle::is_swift_symbol(name.as_bytes()) {
        // With the file discriminators `demangle` leaves out, which tell two private classes of a name apart.
        let full = |class: &str| demangle_runtime_name(class, &DemangleOptions::full());
        return objc::method_name_with(name, full).filter(|method| method.len() <= 4096);
    }
    rampage_swift_demangle::demangle_full(name)
}

/// Whether `name` (with a Mach-O `__Z` already shortened to `_Z`) carries an Itanium or Rust mangling prefix:
/// `_Z` (Itanium, and Rust's legacy `_ZN...E`), `___Z` and `____Z` (block invokes, ELF and Mach-O), `_GLOBAL_`
/// (`_GLOBAL__I_`/`_GLOBAL__D_` global constructors and destructors) or `_R`/`__R` (Rust v0).
fn is_mangled(name: &str) -> bool {
    ["_Z", "___Z", "____Z", "_GLOBAL_", "_R", "__R"].iter().any(|prefix| name.starts_with(prefix))
}

/// Demangles a Microsoft Visual C++ name. Return types, calling conventions, access specifiers and MS keywords
/// are dropped so the output reads like the Itanium demangler's (`Class::method(args)`).
fn demangle_msvc(name: &str) -> Option<String> {
    use msvc_demangler::DemangleFlags as Flags;
    let flags =
        Flags::NO_ACCESS_SPECIFIERS | Flags::NO_FUNCTION_RETURNS | Flags::NO_MS_KEYWORDS | Flags::NO_MEMBER_TYPE;
    let demangled = msvc_demangler::demangle(name, flags).ok()?;
    (!demangled.is_empty() && demangled != name && demangled.len() <= 4096).then_some(demangled)
}

/// Demangles the stored name of an MSVC RTTI type descriptor (`.?AVRect@geo@@`, `.H`) to the type it names
/// (`geo::Rect`, `int`), dropping the `class`/`struct` keyword.
pub fn msvc_type_name(raw: &str) -> Option<String> {
    let decorated = raw.strip_prefix('.')?;
    if !decorated.starts_with("?A") {
        // A fundamental or pointer type (`.H`, `.PEAD`) reads as the parameter of a dummy function.
        let demangled = demangle(&format!("?f@@YAX{decorated}@Z"))?;
        let name = demangled.strip_prefix("f(")?.strip_suffix(')')?;
        return (!name.is_empty()).then(|| name.to_owned());
    }
    let demangled = demangle(&format!("??_R0{decorated}@8"))?;
    let name = demangled
        .strip_suffix("::`RTTI Type Descriptor'")
        .or_else(|| demangled.strip_suffix(" `RTTI Type Descriptor'"))?;
    let name = ["class ", "struct ", "union ", "enum "].iter().find_map(|k| name.strip_prefix(k)).unwrap_or(name);
    (!name.is_empty()).then(|| name.trim().to_owned())
}

#[derive(Debug, Serialize)]
pub struct LanguageMetadata {
    pub symbols: Vec<LanguageSymbol>,
    pub selectors: Vec<Selector>,
    /// Objective-C classes and categories from the runtime metadata, with skipped structures as warnings.
    pub objc: rampage_loaders::objc::ObjcReport,
    /// Swift types, protocol conformances (with witness counts; the witnesses are function names) and protocols from
    /// the `__swift5_*` metadata.
    pub swift: rampage_loaders::swift::SwiftReport,
    pub limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LanguageSymbol {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub original: String,
    pub display: String,
    pub category: &'static str,
    /// For a vtable symbol, the class it belongs to, recovered from the demangled name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub vtable_targets: Vec<u64>,
}

/// The class a vtable belongs to, from its demangled name. The Itanium demanglers spell it `vtable for Foo`
/// (c++filt) or `{vtable(Foo)}` (cpp_demangle); MSVC spells it ``Foo::`vftable'``.
pub fn vtable_class(demangled: &str) -> Option<String> {
    let name = demangled
        .strip_prefix("vtable for ")
        .or_else(|| demangled.strip_prefix("{vtable(").and_then(|rest| rest.strip_suffix(")}")))
        .or_else(|| demangled.strip_suffix("::`vftable'"))?;
    (!name.is_empty()).then(|| name.to_owned())
}

#[derive(Debug, Serialize)]
pub struct Selector {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
}

pub fn metadata(binary: &Binary) -> LanguageMetadata {
    metadata_with_pointer_size(binary, binary.arch.default_pointer_size())
}

fn metadata_with_pointer_size(binary: &Binary, pointer_size: Option<u8>) -> LanguageMetadata {
    let mut symbols = Vec::new();
    let pointer_size = pointer_size.filter(|width| matches!(width, 4 | 8));
    let mut omitted_vtable_targets = false;
    for symbol in &binary.symbols {
        let display = demangle(&symbol.name);
        let normalized =
            symbol.name.strip_prefix('_').filter(|_| symbol.name.starts_with("__Z")).unwrap_or(&symbol.name);
        let category = if symbol.name.contains("OBJC_CLASS_$_") {
            "objc_class"
        } else if normalized.starts_with("_ZTV") || symbol.name.starts_with("??_7") {
            "vtable"
        } else if normalized.starts_with("_ZTI") || normalized.starts_with("_ZTS") || symbol.name.starts_with("??_R") {
            "rtti"
        } else {
            "symbol"
        };
        if display.is_none() && category == "symbol" {
            continue;
        }
        // Only the Itanium layout is decoded here: the first two words are the offset-to-top and the RTTI
        // pointer, so function pointers start at index 2. The MSVC vftable layout differs and is not extracted.
        let mut vtable_targets = Vec::new();
        let itanium_vtable = normalized.starts_with("_ZTV");
        if itanium_vtable && pointer_size.is_none() {
            omitted_vtable_targets = true;
        }
        if let Some(size) = pointer_size.map(u64::from).filter(|&size| itanium_vtable && symbol.size >= size * 3) {
            for index in 2..(symbol.size / size).min(130) {
                let Some(at) = symbol.address.checked_add(index * size) else { break };
                let Some(pointer) = binary.read_pointer(at, size as u8).filter(|&at| binary.is_code(at)) else { break };
                vtable_targets.push(pointer);
            }
        }
        let display = display.unwrap_or_else(|| symbol.name.clone());
        let class_name = (category == "vtable").then(|| vtable_class(&display)).flatten();
        symbols.push(LanguageSymbol {
            address: symbol.address,
            original: symbol.name.clone(),
            display,
            category,
            class_name,
            vtable_targets,
        });
    }
    let mut selectors = Vec::new();
    for section in binary.sections.iter().filter(|section| section.name == "__objc_methname") {
        let Some(bytes) = binary.read(section.address, section.size.min(4 * 1024 * 1024)) else { continue };
        let mut offset = 0;
        for name in bytes.split_inclusive(|&byte| byte == 0).take(20_000) {
            if name.last() == Some(&0)
                && name.len() <= 4096
                && let Ok(text) = std::str::from_utf8(&name[..name.len() - 1])
                && !text.is_empty()
            {
                selectors.push(Selector { address: section.address + offset, name: text.to_owned() });
            }
            offset += name.len() as u64;
        }
    }
    let mut metadata = LanguageMetadata {
        symbols,
        selectors,
        objc: rampage_loaders::objc::parse(binary),
        swift: rampage_loaders::swift::parse(binary),
        limitations: vec![
            "Vtables require sized Itanium ABI symbols and readable function pointers; \
             stripped tables are not guessed."
                .to_owned(),
            "Objective-C selectors are strings, not recovered call edges. Classes and categories come from \
             __objc_classlist and __objc_catlist; legacy arm64e __chain_starts pointers and shared-cache \
             images are not resolved, and method types are raw encodings."
                .to_owned(),
            "Swift types, conformances and protocols come from Mach-O __swift5_types, __swift5_fieldmd, \
             __swift5_proto and __swift5_protos (ELF and COFF Swift sections are not read); class vtables, \
             constrained-extension signatures and the requirement names of the image's own protocols (witnesses \
             are named by position) are not recovered."
                .to_owned(),
            "MSVC names are demangled, but MSVC vtable targets and relative/authenticated vtables are not \
             extracted."
                .to_owned(),
        ],
    };
    if omitted_vtable_targets {
        metadata.limitations.push(
            "Itanium vtable targets were not inspected: native pointer width is unavailable or unsupported.".to_owned(),
        );
    }
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_cpp_macho_and_rust_names_without_changing_plain_names() {
        assert_eq!(demangle("_ZN3Foo3barEi").as_deref(), Some("Foo::bar(int)"));
        assert_eq!(demangle("__ZN3Foo3barEi").as_deref(), Some("Foo::bar(int)"));
        assert!(demangle("_ZTV3Foo").unwrap().contains("Foo"));
        assert_eq!(demangle("_ZN3foo3bar17h0123456789abcdefE").as_deref(), Some("foo::bar"));
        assert_eq!(demangle("main"), None);
        assert_eq!(demangle(&"_Z".repeat(3000)), None);
    }

    #[test]
    fn demangles_swift_names_and_keeps_them_apart_from_itanium() {
        let name = "_$s4main3fooyyFyycfU_";
        assert_eq!(demangle(name).as_deref(), Some("closure #1 in foo()"));
        assert_eq!(demangle("$s4main3fooyySiF").as_deref(), Some("foo(_:)"));
        assert_eq!(demangle("_T0SS").as_deref(), Some("String"));
        assert_eq!(
            demangle("_$s10Foundation6LocaleVSgMd").as_deref(),
            Some("demangling cache variable for type metadata for Locale?")
        );
        // A broken Swift name stays mangled rather than falling through to the Itanium demangler.
        assert_eq!(demangle("_$s4main3fooyyF0"), None);
        // Mach-O Swift 4.0/4.1 names carry one more underscore; a C name with that prefix stays as it is.
        assert_eq!(demangle("__T0SS").as_deref(), Some("String"));
        assert_eq!(demangle("__T0foo"), None);
        // Versioned ELF names stay mangled, C++ and Swift alike (see docs/known-limits.md).
        assert_eq!(demangle("_ZN3Foo3barEi@plt"), None);
        assert_eq!(demangle("$sSS@plt"), None);
        // The old Swift mangling is not demangled, and is not misread as Itanium or Rust.
        assert_eq!(demangle("_TtSi"), None);
    }

    #[test]
    fn objective_c_methods_name_their_swift_class() {
        assert_eq!(demangle("-[_TtC4Demo4Bird ping]").as_deref(), Some("-[Demo.Bird ping]"));
        assert_eq!(
            demangle("+[_TtCC4Demo4Bird4Nest(Eggs) hatch:in:]").as_deref(),
            Some("+[Demo.Bird.Nest(Eggs) hatch:in:]")
        );
        let private = "-[_TtC4DemoP33_0123456789ABCDEF0123456789ABCDEF6Helper run]";
        assert_eq!(demangle(private).as_deref(), Some("-[Demo.Helper run]"));
        assert_eq!(
            demangle_swift_full(private).as_deref(),
            Some("-[Demo.(Helper in _0123456789ABCDEF0123456789ABCDEF) run]")
        );
        // A class local to a function is named with it, as `swift-demangle` does.
        assert_eq!(
            demangle("-[_TtCF4test3runFT_T_L_7Watcher init]").as_deref(),
            Some("-[Watcher #1 in test.run() -> () init]")
        );
        for name in ["-[Bird ping]", "-[_TtC4Demo9Bird ping]", "-[_TtC4Demo4Bird", "-[", "[_TtC4Demo4Bird ping]"] {
            assert_eq!(demangle(name), None, "{name}");
            assert_eq!(demangle_swift_full(name), None, "{name}");
        }
        assert_eq!(demangle("_TF4main3fooFT_T_"), None);
        assert_eq!(demangle("_ZN3Foo3barEi").as_deref(), Some("Foo::bar(int)"));
        assert_eq!(demangle("_RNvC3foo3bar").as_deref(), Some("foo::bar"));
    }

    #[test]
    fn missing_vtable_width_keeps_names_but_marks_targets_unexamined() {
        let mut binary =
            Binary::from_snapshot_bytes(include_bytes!("../../../tests/data/runtime-arm64.snapshot.json").to_vec())
                .unwrap();
        // Supplied symbol metadata tests reporting, not producer identity or a class-layout assertion.
        binary.symbols.push(rampage_loaders::Symbol {
            name: "_ZTV3Foo".to_owned(),
            address: 0x3000,
            size: 24,
            kind: rampage_loaders::SymbolKind::Data,
        });
        let metadata = metadata_with_pointer_size(&binary, None);
        let symbol = metadata.symbols.iter().find(|symbol| symbol.original == "_ZTV3Foo").unwrap();
        assert_eq!(symbol.class_name.as_deref(), Some("Foo"));
        assert!(symbol.vtable_targets.is_empty());
        assert!(metadata.limitations.iter().any(|text| text.contains("vtable targets were not inspected")));
    }

    #[test]
    fn vtable_class_reads_every_demangler_spelling() {
        assert_eq!(vtable_class("vtable for Foo").as_deref(), Some("Foo"));
        assert_eq!(vtable_class("{vtable(Foo::Bar)}").as_deref(), Some("Foo::Bar"));
        assert_eq!(vtable_class("Foo::`vftable'").as_deref(), Some("Foo"));
        assert_eq!(vtable_class("Foo::bar(int)"), None);
    }

    #[test]
    fn msvc_type_descriptor_names_demangle_to_types() {
        assert_eq!(msvc_type_name(".?AVRect@geo@@").as_deref(), Some("geo::Rect"));
        assert_eq!(msvc_type_name(".?AUError@@").as_deref(), Some("Error"));
        assert_eq!(msvc_type_name(".?AV?$Box@H@@").as_deref(), Some("Box<int>"));
        assert_eq!(msvc_type_name(".H").as_deref(), Some("int"));
        assert_eq!(msvc_type_name(".PEAD").as_deref(), Some("char *"));
        assert_eq!(msvc_type_name("?AUError@@"), None);
    }

    #[test]
    fn bare_names_that_spell_builtin_types_are_not_demangled() {
        // cpp_demangle reads `f`, `i` and `v` as the types float, int and void.
        for name in ["f", "i", "v", "c", "Pc", "St", "N3FooE", "RCC_IRQHandler", "Reset_Handler", "ZN3fooE"] {
            assert_eq!(demangle(name), None, "{name}");
        }
        assert_eq!(demangle("_Z1fv").as_deref(), Some("f()"));
        assert_eq!(demangle("_Z1fi").as_deref(), Some("f(int)"));
        assert_eq!(demangle("__Z1ff").as_deref(), Some("f(float)"));
        assert_eq!(demangle("_RNvC3foo3bar").as_deref(), Some("foo::bar"));
        let block = Some("invocation function for block in foo()");
        assert_eq!(demangle("___Z3foov_block_invoke").as_deref(), block);
        assert_eq!(demangle("____Z3foov_block_invoke").as_deref(), block);
        assert_eq!(demangle("_GLOBAL__I__Z3foov").as_deref(), Some("global constructors keyed to foo()"));
        assert_eq!(demangle("_GLOBAL__D__Z3foov").as_deref(), Some("global destructors keyed to foo()"));
    }

    #[test]
    fn demangles_msvc_names() {
        assert_eq!(demangle("?func@@YAHHH@Z").as_deref(), Some("func(int,int)"));
        assert_eq!(demangle("?bar@Foo@@QEAAHH@Z").as_deref(), Some("Foo::bar(int)"));
        assert_eq!(demangle("??0Foo@@QEAA@XZ").as_deref(), Some("Foo::Foo(void)"));
        assert!(demangle("??_7Foo@@6B@").unwrap().contains("Foo"));
        // A plain name and an Itanium name are not MSVC; the '?' gate must not swallow them.
        assert_eq!(demangle("?notmangled"), None);
        assert_eq!(demangle("_ZN3Foo3barEi").as_deref(), Some("Foo::bar(int)"));
    }

    #[test]
    fn exponential_cpp_substitutions_stop_at_the_output_budget() {
        let digits = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut name = "_Z1f1AIiE".to_owned();
        for index in 0..18 {
            let letter = char::from(b'B' + index as u8);
            let substitution = char::from(digits[2 * index]);
            name.push_str(&format!("1{letter}IS{substitution}_S{substitution}_E"));
        }
        assert!(name.len() < 200);
        assert_eq!(demangle(&name), None);
    }
}
