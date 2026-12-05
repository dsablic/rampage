//! Hand-built images: the descriptors as the Swift compiler lays them out, at addresses chosen by each test.

use std::collections::HashMap;

use super::*;

const BASE: u64 = 0x1000;
const SIZE: usize = 0x3000;
/// Code occupies the first 0x800 bytes.
const CODE_END: u64 = BASE + 0x800;

enum Slot {
    Local(u64),
    Import(&'static str),
}

struct Image {
    bytes: Vec<u8>,
    slots: HashMap<u64, Slot>,
    sections: Vec<(&'static str, u64, u64)>,
}

impl Image {
    fn new() -> Self {
        Self { bytes: vec![0; SIZE], slots: HashMap::new(), sections: Vec::new() }
    }

    fn at(&self, address: u64) -> usize {
        (address - BASE) as usize
    }

    fn u32(&mut self, address: u64, value: u32) {
        let at = self.at(address);
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn u16(&mut self, address: u64, value: u16) {
        let at = self.at(address);
        self.bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    /// A relative direct pointer at `address` to `target`.
    fn rel(&mut self, address: u64, target: u64) {
        self.u32(address, (target.wrapping_sub(address)) as u32);
    }

    /// A relative indirect pointer at `address` through the slot at `slot`.
    fn indirect(&mut self, address: u64, slot: u64, holds: Slot) {
        self.u32(address, (slot.wrapping_sub(address)) as u32 | 1);
        self.slots.insert(slot, holds);
    }

    fn bytes_at(&mut self, address: u64, bytes: &[u8]) {
        let at = self.at(address);
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A mangled name at `address`: `parts` with each `Ref(target)` a direct context symbolic reference.
    fn mangled(&mut self, address: u64, parts: &[Part]) {
        let mut at = address;
        for part in parts {
            match part {
                Part::Text(text) => {
                    self.bytes_at(at, text.as_bytes());
                    at += text.len() as u64;
                }
                Part::Ref(target) => {
                    self.bytes_at(at, &[1]);
                    self.rel(at + 1, *target);
                    at += 5;
                }
                Part::IndirectRef(slot, holds) => {
                    self.bytes_at(at, &[2]);
                    self.rel(at + 1, *slot);
                    self.slots.insert(*slot, holds());
                    at += 5;
                }
            }
        }
        self.bytes_at(at, &[0]);
    }

    fn section(&mut self, name: &'static str, records: &[(u64, u32)]) -> u64 {
        // Sections of records live at 0x3800 + 0x40 * index.
        let address = BASE + 0x2800 + 0x40 * self.sections.len() as u64;
        for (index, &(target, bits)) in records.iter().enumerate() {
            let at = address + 4 * index as u64;
            self.u32(at, (target.wrapping_sub(at)) as u32 | bits);
        }
        self.sections.push((name, address, 4 * records.len() as u64));
        address
    }

    fn module(&mut self, address: u64, name: &str) {
        self.u32(address, KIND_MODULE as u32);
        self.rel(address + 8, address + 0x10);
        self.bytes_at(address + 0x10, format!("{name}\0").as_bytes());
    }
}

enum Part {
    Text(&'static str),
    Ref(u64),
    IndirectRef(u64, fn() -> Slot),
}

impl SwiftImage for Image {
    fn bytes(&self, address: u64, len: u64) -> Option<&[u8]> {
        let start = usize::try_from(address.checked_sub(BASE)?).ok()?;
        self.bytes.get(start..start.checked_add(usize::try_from(len).ok()?)?)
    }

    fn bytes_to_end(&self, address: u64) -> Option<&[u8]> {
        self.bytes.get(usize::try_from(address.checked_sub(BASE)?).ok()?..)
    }

    fn pointer(&self, address: u64) -> Option<Pointer<'_>> {
        match self.slots.get(&address)? {
            Slot::Local(target) => Some(Pointer::Local(*target)),
            Slot::Import(name) => Some(Pointer::Import(name)),
        }
    }

    fn is_code(&self, address: u64) -> bool {
        (BASE..CODE_END).contains(&address)
    }

    fn sections(&self, name: &str) -> Vec<(u64, u64)> {
        self.sections.iter().filter(|(n, ..)| *n == name).map(|&(_, a, s)| (a, s)).collect()
    }

    fn pointer_size(&self) -> u64 {
        8
    }
}

const MODULE: u64 = 0x1800;
const POINT: u64 = 0x1900;
const SHAPE: u64 = 0x1a00;
const BOX: u64 = 0x1b00;
const DRAWABLE: u64 = 0x1c00;
const POINT_EQUATABLE: u64 = 0x1d00;
const BOX_DRAWABLE: u64 = 0x1e00;
const STRINGS: u64 = 0x2000;
const SLOTS: u64 = 0x2400;

/// A struct `Point { var x: Int; let next: Point? }` with an `Equatable` conformance through resilient witnesses,
/// a class `Shape: Base.Thing`, a generic struct `Box<T>`, and an own protocol `Drawable` (a method and a getter)
/// that `Box` conforms to through a witness table.
fn sample() -> Image {
    let mut image = Image::new();
    image.module(MODULE, "Main");

    // struct Point: flags, parent, name, accessor, fields, NumFields, FieldOffsetVectorOffset.
    image.u32(POINT, 0x40 | KIND_STRUCT as u32);
    image.rel(POINT + 4, MODULE);
    image.rel(POINT + 8, STRINGS);
    image.bytes_at(STRINGS, b"Point\0");
    image.rel(POINT + 12, BASE + 0x10);
    image.rel(POINT + 16, POINT + 0x40);
    let fields = POINT + 0x40;
    image.u16(fields + 8, 0);
    image.u16(fields + 10, 12);
    image.u32(fields + 12, 2);
    image.u32(fields + 16, FIELD_VAR);
    image.rel(fields + 20, STRINGS + 0x10);
    image.mangled(STRINGS + 0x10, &[Part::Text("Si")]);
    image.rel(fields + 24, STRINGS + 0x18);
    image.bytes_at(STRINGS + 0x18, b"x\0");
    image.rel(fields + 32, STRINGS + 0x20);
    image.mangled(STRINGS + 0x20, &[Part::Ref(POINT), Part::Text("Sg")]);
    image.rel(fields + 36, STRINGS + 0x30);
    image.bytes_at(STRINGS + 0x30, b"next\0");

    // class Shape: Base.Thing (an imported class descriptor, reached through a slot).
    image.u32(SHAPE, 0x40 | KIND_CLASS as u32);
    image.rel(SHAPE + 4, MODULE);
    image.rel(SHAPE + 8, STRINGS + 0x40);
    image.bytes_at(STRINGS + 0x40, b"Shape\0");
    image.rel(SHAPE + 12, BASE + 0x20);
    image.rel(SHAPE + 20, STRINGS + 0x50);
    image.mangled(STRINGS + 0x50, &[Part::IndirectRef(SLOTS, || Slot::Import("_$s4Base5ThingCMn"))]);

    // struct Box<T>: generic, the header after the instantiation cache and pattern.
    image.u32(BOX, FLAG_GENERIC | 0x40 | KIND_STRUCT as u32);
    image.rel(BOX + 4, MODULE);
    image.rel(BOX + 8, STRINGS + 0x60);
    image.bytes_at(STRINGS + 0x60, b"Box\0");
    image.rel(BOX + 12, BASE + 0x30);
    image.u16(BOX + 36, 1);

    // protocol Drawable { func draw(); var size: Int { get } }.
    image.u32(DRAWABLE, 0x40 | KIND_PROTOCOL as u32);
    image.rel(DRAWABLE + 4, MODULE);
    image.rel(DRAWABLE + 8, STRINGS + 0x70);
    image.bytes_at(STRINGS + 0x70, b"Drawable\0");
    image.u32(DRAWABLE + 16, 2);
    image.u32(DRAWABLE + 24, 0x11);
    image.u32(DRAWABLE + 32, 0x13);
    image.rel(DRAWABLE + 36, BASE + 0x400);

    // Point: Equatable, resilient: one witness for the imported `==` method descriptor.
    image.indirect(POINT_EQUATABLE, SLOTS + 8, Slot::Import("_$sSQMp"));
    image.rel(POINT_EQUATABLE + 4, POINT);
    image.u32(POINT_EQUATABLE + 12, CONFORMANCE_RESILIENT_WITNESSES | 0x20000);
    image.u32(POINT_EQUATABLE + 16, 1);
    image.indirect(POINT_EQUATABLE + 20, SLOTS + 16, Slot::Import("_$sSQ2eeoiySbx_xtFZTq"));
    image.rel(POINT_EQUATABLE + 24, BASE + 0x100);

    // Box: Drawable, with a witness table pattern: the descriptor, then one entry per requirement.
    let table = SLOTS + 0x100;
    image.rel(BOX_DRAWABLE, DRAWABLE);
    image.rel(BOX_DRAWABLE + 4, BOX);
    image.rel(BOX_DRAWABLE + 8, table);
    image.slots.insert(table, Slot::Local(BOX_DRAWABLE));
    image.slots.insert(table + 8, Slot::Local(BASE + 0x200));
    image.slots.insert(table + 16, Slot::Local(BASE + 0x210));

    image.section("__swift5_types", &[(POINT, 0), (SHAPE, 0), (BOX, 0)]);
    image.section("__swift5_protos", &[(DRAWABLE, 0)]);
    image.section("__swift5_proto", &[(POINT_EQUATABLE, 0), (BOX_DRAWABLE, 0)]);
    image
}

#[test]
fn types_fields_superclass_and_generics() {
    let report = parse_image(&sample());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let names: Vec<_> = report.types.iter().map(|ty| (ty.kind, ty.name.as_str(), ty.generic_params)).collect();
    assert_eq!(names, [("struct", "Main.Point", 0), ("class", "Main.Shape", 0), ("struct", "Main.Box", 1)]);
    let point = &report.types[0];
    let fields: Vec<_> = point.fields.iter().map(|f| (f.name.as_str(), f.type_name.as_deref(), f.var)).collect();
    assert_eq!(fields, [("x", Some("Int"), true), ("next", Some("Point?"), false)]);
    assert_eq!(report.types[1].superclass.as_deref(), Some("Thing"));
    let accessors: Vec<_> =
        report.types.iter().map(|ty| ty.metadata_accessor.as_ref().map(|f| (f.address, f.name.as_str()))).collect();
    assert_eq!(
        accessors,
        [
            Some((BASE + 0x10, "type metadata accessor for Point")),
            Some((BASE + 0x20, "type metadata accessor for Shape")),
            Some((BASE + 0x30, "type metadata accessor for Box")),
        ]
    );
}

#[test]
fn protocols_and_conformances_name_their_witnesses() {
    let report = parse_image(&sample());
    let drawable = &report.protocols[0];
    assert_eq!(drawable.name, "Main.Drawable");
    let kinds: Vec<_> = drawable.requirements.iter().map(|r| (r.kind, r.instance)).collect();
    assert_eq!(kinds, [("method", true), ("getter", true)]);
    assert_eq!(drawable.requirements[1].default_implementation, Some(BASE + 0x400));

    let equatable = &report.conformances[0];
    assert_eq!(
        (equatable.type_name.as_deref(), equatable.protocol.as_deref()),
        (Some("Main.Point"), Some("Swift.Equatable"))
    );
    assert_eq!(equatable.witnesses.len(), 1);
    assert_eq!(equatable.witnesses[0].address, BASE + 0x100);
    assert_eq!(
        equatable.witnesses[0].name,
        "protocol witness for static Equatable.== infix(_:_:) in conformance Point"
    );
    assert_eq!(equatable.witnesses[0].requirement.as_deref(), Some("static Equatable.== infix(_:_:)"));

    let boxed = &report.conformances[1];
    assert_eq!(boxed.witness_table, Some(SLOTS + 0x100));
    let witnesses: Vec<_> = boxed.witnesses.iter().map(|w| (w.address, w.name.as_str())).collect();
    assert_eq!(
        witnesses,
        [
            (BASE + 0x200, "protocol witness #1 (method) for Drawable in conformance Box<A>"),
            (BASE + 0x210, "protocol witness #2 (getter) for Drawable in conformance Box<A>"),
        ]
    );
    assert_eq!(report.function_names().len(), 6);
}

#[test]
fn a_function_named_two_ways_is_left_unnamed() {
    let mut image = sample();
    // Box's second witness is Point's accessor too.
    image.slots.insert(SLOTS + 0x110, Slot::Local(BASE + 0x10));
    let names = parse_image(&image).function_names();
    assert!(!names.contains_key(&(BASE + 0x10)));
    assert_eq!(names.len(), 4);
}

#[test]
fn private_types_are_named_through_their_anonymous_context_local_ones_are_not() {
    let mut image = sample();
    // Point's parent becomes a private declaration's anonymous context (flags, parent) under the module.
    let anonymous = 0x1f00;
    image.u32(anonymous, 0x40 | KIND_ANONYMOUS as u32);
    image.rel(anonymous + 4, MODULE);
    image.rel(POINT + 4, anonymous);
    let report = parse_image(&image);
    assert_eq!(report.types[0].name, "Main.Point");
    assert!(!report.types[0].local);
    assert_eq!(report.types[0].metadata_accessor.as_ref().unwrap().name, "type metadata accessor for Point");
    // A function's anonymous context above it: a local type, listed but its functions not named.
    let function = 0x1f10;
    image.u32(function, 0x40 | KIND_ANONYMOUS as u32);
    image.rel(function + 4, MODULE);
    image.rel(anonymous + 4, function);
    let report = parse_image(&image);
    assert!(report.types[0].local);
    assert!(report.types[0].metadata_accessor.is_none());
    assert!(report.conformances[0].witnesses.is_empty());
}

#[test]
fn hostile_metadata_is_bounded_and_warned() {
    // A parent chain that loops.
    let mut image = sample();
    image.rel(MODULE + 4, POINT);
    image.u32(MODULE, KIND_STRUCT as u32);
    let report = parse_image(&image);
    assert!(report.types.iter().all(|ty| ty.name != "Main.Point"));
    assert!(report.warnings.iter().any(|w| w.contains("loops")), "{:?}", report.warnings);

    // A context that is its own parent.
    let mut image = sample();
    image.rel(POINT + 4, POINT);
    let report = parse_image(&image);
    assert!(report.types.iter().all(|ty| !ty.name.contains("Point")));

    // Offsets out of the image, and huge counts.
    let mut image = sample();
    image.u32(POINT + 8, 0x7fff_0000);
    image.u32(POINT + 0x40 + 12, u32::MAX);
    image.u32(SHAPE + 0x40, 0);
    image.u32(DRAWABLE + 16, u32::MAX);
    image.u32(DRAWABLE + 12, u32::MAX);
    image.u32(POINT_EQUATABLE + 16, u32::MAX);
    image.u32(image.sections[0].1, 0x8000_0000);
    let report = parse_image(&image);
    assert!(report.types.iter().all(|ty| ty.name != "Main.Point"));
    assert!(report.protocols[0].requirements.is_empty());
    assert!(report.conformances.iter().all(|c| c.witnesses.is_empty() || c.address == BOX_DRAWABLE));
    assert!(!report.warnings.is_empty());

    // A mangled name whose symbolic reference reaches an extension that extends itself.
    let mut image = sample();
    let extension = 0x1f00;
    image.u32(extension, KIND_EXTENSION as u32);
    image.rel(extension + 4, MODULE);
    image.rel(extension + 8, STRINGS + 0x200);
    image.mangled(STRINGS + 0x200, &[Part::Ref(SHAPE), Part::Text("y"), Part::Ref(extension), Part::Text("G")]);
    image.rel(POINT + 4, extension);
    image.rel(SHAPE + 4, extension);
    let report = parse_image(&image);
    assert!(report.types.len() <= 3);
}

#[test]
fn every_byte_flip_of_the_sample_is_survived() {
    let sample = sample();
    for at in (0x800..0x2900).step_by(3) {
        for value in [0x00, 0x01, 0x7f, 0xff] {
            let mut image = sample_clone(&sample);
            image.bytes[at] = value;
            let _ = parse_image(&image);
        }
    }
}

fn sample_clone(image: &Image) -> Image {
    let slots = image
        .slots
        .iter()
        .map(|(&at, slot)| {
            (
                at,
                match slot {
                    Slot::Local(target) => Slot::Local(*target),
                    Slot::Import(name) => Slot::Import(name),
                },
            )
        })
        .collect();
    Image { bytes: image.bytes.clone(), slots, sections: image.sections.clone() }
}

#[test]
fn extensions_that_reference_each_other_stay_bounded() {
    // 8 structs, each inside an extension whose extended type names five of the structs as generic arguments: every
    // name reaches the others, which reach it again. The nesting bound fails the innermost demangling, and the
    // failure ends each level at its first reference, so the work stays linear.
    let mut image = sample();
    let at = |index: u64| 0x2500 + index * 0x80;
    let count = 8u64;
    for index in 0..count {
        let extension = at(index);
        let structure = extension + 0x40;
        // Generic with a requirement the struct lacks, so the extension is not read as the struct itself.
        image.u32(extension, FLAG_GENERIC | KIND_EXTENSION as u32);
        image.rel(extension + 4, MODULE);
        image.rel(extension + 8, extension + 0x14);
        image.u16(extension + 14, 1);
        let mut parts = vec![Part::Ref(at((index + 1) % count) + 0x40), Part::Text("y")];
        for step in 2..7 {
            parts.push(Part::Ref(at((index + step) % count) + 0x40));
        }
        parts.push(Part::Text("G"));
        image.mangled(extension + 0x14, &parts);
        image.u32(structure, KIND_STRUCT as u32);
        image.rel(structure + 4, extension);
        image.rel(structure + 8, STRINGS + 0x60);
    }
    image.sections[0] = ("__swift5_types", 0, 0);
    let types: Vec<(u64, u32)> = (0..count).map(|index| (at(index) + 0x40, 0)).collect();
    image.section("__swift5_types", &types);
    let started = std::time::Instant::now();
    let report = parse_image(&image);
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(report.types.is_empty());
    assert!(report.warnings.iter().any(|w| w.contains("no resolvable name")), "{:?}", report.warnings);
}

/// Makes `Box: Drawable` conditional on one requirement of `kind` (`GenericRequirementKind`).
fn condition_box_drawable(image: &mut Image, kind: u32) {
    image.u32(BOX_DRAWABLE + 12, 1 << 8);
    image.u32(BOX_DRAWABLE + 16, kind);
}

/// The names of `Box: Drawable`'s witnesses.
fn box_witnesses(image: &Image) -> Vec<String> {
    let report = parse_image(image);
    let boxed = report.conformances.iter().find(|c| c.address == BOX_DRAWABLE).unwrap();
    boxed.witnesses.iter().map(|w| w.name.clone()).collect()
}

#[test]
fn conditions_the_mangling_rewrites_leave_witnesses_unnamed() {
    // A protocol condition (`where T: P`) prints the conditional signature; Box's own signature has one
    // unconstrained parameter, so it prints as `<A>`.
    let mut image = sample();
    condition_box_drawable(&mut image, 0);
    assert_eq!(box_witnesses(&image)[0], "protocol witness #1 (method) for Drawable in conformance <A> Box<A>");
    // Same-type (`where T == Int` mangles as `Box<Int>`), same-conformance, same-shape and invertible-protocol
    // conditions are not reproduced: no names.
    for kind in [REQUIREMENT_SAME_TYPE, REQUIREMENT_SAME_CONFORMANCE, REQUIREMENT_SAME_SHAPE, REQUIREMENT_INVERTED] {
        let mut image = sample();
        condition_box_drawable(&mut image, kind);
        assert!(box_witnesses(&image).is_empty(), "kind {kind}");
    }
    // An unreadable condition: no names either.
    let mut image = sample();
    image.u32(BOX_DRAWABLE + 12, 0xff << 8);
    image.sections.retain(|(name, ..)| *name != "__swift5_types");
    let report = parse_image(&image);
    assert!(report.conformances.iter().all(|c| c.address != BOX_DRAWABLE || c.witnesses.is_empty()));
}

#[test]
fn a_conditional_signature_prints_empty_unless_the_type_has_one_plain_parameter() {
    // ASTMangler drops the type's own parameters from a conditional signature; it prints `<A>` only when the type's
    // signature is exactly one parameter and no requirements, else `<>`.
    let requirements = BOX + 48;
    let with_requirement = |kind: u32| {
        let mut image = sample();
        condition_box_drawable(&mut image, 0);
        image.u16(BOX + 38, 1);
        image.u32(requirements, kind);
        box_witnesses(&image)
    };
    // `Box<T: Hashable>`.
    assert_eq!(with_requirement(0)[0], "protocol witness #1 (method) for Drawable in conformance <> Box<A>");
    // `Box<T: ~Copyable>`: an inverse is not a requirement of the signature.
    assert_eq!(
        with_requirement(REQUIREMENT_INVERTED)[0],
        "protocol witness #1 (method) for Drawable in conformance <A> Box<A>"
    );
    // `Box<T, U>`.
    let mut image = sample();
    condition_box_drawable(&mut image, 0);
    image.u16(BOX + 36, 2);
    assert_eq!(box_witnesses(&image)[0], "protocol witness #1 (method) for Drawable in conformance <> Box<A, B>");
}

#[test]
fn standard_library_conformances_use_the_declared_signatures() {
    // `extension Range: Drawable where Bound: Drawable`: Range is `<Bound: Comparable>`, so `<>`; Array is
    // `<Element>`, so `<A>`.
    let named = |symbol: &'static str| {
        let mut image = sample();
        condition_box_drawable(&mut image, 0);
        image.u32(BOX_DRAWABLE + 12, (1 << 8) | (1 << 3));
        image.rel(BOX_DRAWABLE + 4, SLOTS + 0x40);
        image.slots.insert(SLOTS + 0x40, Slot::Import(symbol));
        box_witnesses(&image)
    };
    assert_eq!(named("_$sSnMn")[0], "protocol witness #1 (method) for Drawable in conformance <> Range<A>");
    assert_eq!(named("_$sSNMn")[0], "protocol witness #1 (method) for Drawable in conformance <> ClosedRange<A>");
    assert_eq!(named("_$sSaMn")[0], "protocol witness #1 (method) for Drawable in conformance <A> [A]");
    // A type the table does not know: no names.
    assert!(named("_$s4Lib5ThingVMn").is_empty());
}

#[test]
fn imported_c_types_take_their_abi_name() {
    // `struct Decimal` imported from C as the typedef'd `NSDecimal`: the name is followed by import info, whose `N`
    // component is the name the mangling uses.
    let mut image = sample();
    image.module(MODULE, "__C");
    image.u32(POINT, TYPE_HAS_IMPORT_INFO | 0x40 | KIND_STRUCT as u32);
    image.bytes_at(STRINGS, b"Decimal\0NNSDecimal\0\0");
    let report = parse_image(&image);
    let point = report.types.iter().find(|ty| ty.address == POINT).unwrap();
    assert_eq!(point.name, "__C.NSDecimal");
    assert_eq!(point.metadata_accessor.as_ref().unwrap().name, "type metadata accessor for NSDecimal");
}

#[test]
fn a_huge_generic_parameter_count_is_refused_quickly() {
    let mut image = sample();
    image.u16(BOX + 36, 0xffff);
    image.u16(BOX + 38, 0xffff);
    condition_box_drawable(&mut image, 0);
    let started = std::time::Instant::now();
    let report = parse_image(&image);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    assert!(report.types.iter().all(|ty| ty.address != BOX));
    assert!(box_witnesses(&image).is_empty());
    assert!(report.warnings.iter().any(|w| w.contains("generic parameters")), "{:?}", report.warnings);
}
