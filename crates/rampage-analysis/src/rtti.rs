//! Recover C++ class names and base-class edges from RTTI data in stripped binaries.
//!
//! This complements the symbol-driven path in [`crate::classes`]: when a binary carries no named vtable or
//! typeinfo symbols, the compiler-emitted RTTI structures in its data still name the classes and spell out the
//! inheritance graph. The core is a pure function over a mapped image (byte ranges with virtual addresses,
//! pointer width and endianness), so it is unit-testable with hand-built little-endian 32- and 64-bit blobs.
//! [`recover`] adapts a loaded [`Binary`] to that core, returning a checked limitation when its format,
//! pointer width or ABI cannot be inspected. An unsupported source is not an examined zero-class result.
//!
//! The scan is deliberately conservative to avoid naming non-C++ data: every followed pointer must land in a
//! mapped range, every type name must demangle through the project's existing demanglers, and the work is
//! bounded by fixed caps.

use std::collections::BTreeMap;

use rampage_loaders::{Binary, Format, SectionKind};
use serde::Serialize;

/// Largest file-backed span taken from any one section.
const MAX_SECTION_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on emitted classes.
const MAX_RECORDS: usize = 65_536;
/// Upper bound on pointer-aligned positions probed in one range. Per range, so a large leading range cannot starve
/// the ones after it; the total stays bounded by the file-backed bytes.
const MAX_SCAN_POSITIONS: usize = 8_000_000;
/// Upper bound on base entries considered for one class.
const MAX_BASES: usize = 1024;
/// Upper bound on a mangled type-name string.
const MAX_NAME_BYTES: usize = 4096;
/// A candidate vtable pointer shared by at least this many Itanium records is treated as a typeinfo category
/// vtable even when it cannot be dereferenced (its target is an unresolved external in a stripped image).
const MIN_SHARED_VTABLE: usize = 3;

/// Why the top-level native RTTI adapter did not inspect a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RttiLimitation {
    UnknownPointerWidth,
    UnsupportedPointerWidth(u8),
    UnsupportedFormat(Format),
    UnsupportedMips64N32Abi,
}

impl std::fmt::Display for RttiLimitation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownPointerWidth => formatter.write_str("RTTI pointer width is unknown"),
            Self::UnsupportedPointerWidth(width) => {
                write!(formatter, "RTTI pointer width {width} bytes is unsupported; expected 4 or 8")
            }
            Self::UnsupportedFormat(format) => {
                write!(formatter, "RTTI recovery is unsupported for {format:?} images")
            }
            Self::UnsupportedMips64N32Abi => formatter.write_str("unsupported MIPS64 ELFCLASS32/N32 RTTI pointer ABI"),
        }
    }
}

impl std::error::Error for RttiLimitation {}

/// A recovered class: its demangled name, the raw RTTI name, and the demangled direct base-class edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RttiClass {
    pub name: String,
    /// The raw type name found in the image (an Itanium mangled fragment, or an MSVC `.?A...` name).
    pub mangled: String,
    pub abi: &'static str,
    /// Virtual address of the record the name was read from (Itanium typeinfo, or MSVC TypeDescriptor).
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub type_info: u64,
    pub bases: Vec<String>,
    pub source: &'static str,
    /// An Itanium class's primary vtable: its address point (slot 0, where an object's vptr points), found by the
    /// word holding this typeinfo's address after a zero offset-to-top.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub vtable: Option<u64>,
    /// That vtable's slot targets, in order (the class's virtual methods, inherited ones included); a listing may
    /// keep only the first [`MAX_LISTED_SLOTS`], with `slot_count` saying how many there are.
    #[serde(serialize_with = "rampage_arch::hex::addresses", skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<u64>,
    #[serde(skip_serializing_if = "is_zero")]
    pub slot_count: usize,
    /// What a listing adds about the class's code; empty until one does.
    #[serde(flatten)]
    pub detail: ClassDetail,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// Slots of a class's vtable an [`RttiClass`] row lists.
pub const MAX_LISTED_SLOTS: usize = 64;

/// A listed class's code: the functions that store its vptr and what each vtable slot is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClassDetail {
    /// Slots past [`MAX_LISTED_SLOTS`] the row leaves out.
    #[serde(skip_serializing_if = "is_zero")]
    pub slots_cut: usize,
    /// Functions outside every vtable that store this class's vtable address point at offset 0 of an object (when
    /// a more-derived class's vptr is stored there too, the function counts for that class only).
    #[serde(serialize_with = "rampage_arch::hex::addresses", skip_serializing_if = "Vec::is_empty")]
    pub constructors: Vec<u64>,
    /// This class's slots that store its vptr at offset 0, or that the complete/deleting pair names.
    #[serde(serialize_with = "rampage_arch::hex::addresses", skip_serializing_if = "Vec::is_empty")]
    pub destructors: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_roles: Option<SlotRoles>,
    /// `decompile` `at` for the slots this class overrides or adds (every slot of a class without a known base),
    /// leaving out destructors, thunks, pure, empty, getter and setter slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decompile_overrides: Option<DecompileHint>,
    /// Every slot of the vtable by number, `None` for a zero word (a pure virtual or imported method the dynamic
    /// linker fills); not listed.
    #[serde(skip)]
    pub numbered_slots: Vec<Option<u64>>,
    /// Itanium: the direct bases' typeinfo addresses (names can repeat across a program's classes); not listed.
    #[serde(skip)]
    pub base_type_infos: Vec<u64>,
    /// Itanium: the primary base's typeinfo address (the single base, or the non-virtual base at offset 0, whose
    /// vtable this class's extends); not listed.
    #[serde(skip)]
    pub primary_base: Option<u64>,
}

/// Slot numbers by role, as ranges (`"0-2,5"`); a role no slot has is left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SlotRoles {
    /// The primary base whose vtable the slots are compared with (the first direct base with a known vtable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Same target as the base's slot at that number.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub inherited: String,
    /// A different target than the base's slot at that number.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub overrides: String,
    /// Past the base's last slot: virtual methods this class adds.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub added: String,
    /// The complete-object (D1) destructor: the slot before the deleting one, which calls it or also stores the
    /// vptr.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub complete_destructor: Option<usize>,
    /// The deleting (D0) destructor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleting_destructor: Option<usize>,
    /// `this`-adjusting thunks: an add or subtract on the first argument, then a branch.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub thunks: String,
    /// A zero word in the file (a pure virtual method, filled by the dynamic linker), or the C++ runtime's
    /// pure-virtual handler by name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pure: String,
    /// Functions that return at once.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub empty: String,
    /// Functions that load a field of `this` into the result register and return.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub getters: String,
    /// Functions that store their second argument into a field of `this` and return.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub setters: String,
    /// Slots whose first instructions call through `this`'s vtable, as `slot:called slot` (`"4:33,7:12"`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub calls_slots: String,
}

/// A ready `decompile` call for a class's own virtual methods.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DecompileHint {
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub at: Vec<u64>,
    /// Methods past the 16 one call takes.
    #[serde(skip_serializing_if = "is_zero")]
    pub more: usize,
}

/// `indices` (ascending) as ranges: `[0, 1, 2, 5]` is `"0-2,5"`.
pub fn index_ranges(indices: &[usize]) -> String {
    let mut text = String::new();
    let mut index = 0;
    while index < indices.len() {
        let start = indices[index];
        let mut end = start;
        while index + 1 < indices.len() && indices[index + 1] == end + 1 {
            index += 1;
            end += 1;
        }
        if !text.is_empty() {
            text.push(',');
        }
        text.push_str(&if start == end { start.to_string() } else { format!("{start}-{end}") });
        index += 1;
    }
    text
}

/// A read-only mapped byte range at a virtual address.
pub struct MappedRange<'a> {
    pub vaddr: u64,
    pub bytes: &'a [u8],
}

/// A mapped image presented to the parsers: byte ranges plus the ABI's pointer width and endianness.
pub struct Image<'a> {
    /// Sorted by start address.
    ranges: Vec<MappedRange<'a>>,
    pointer_size: u8,
    big_endian: bool,
    /// Mach-O chained rebases as (location, loaded target), sorted by location: the stored bytes there are a
    /// chain encoding, so a pointer read at a location returns its target instead.
    rebases: &'a [(u64, u64)],
    /// Locations a chained or classic bind fills with an Itanium typeinfo category vtable
    /// (`__cxxabiv1::__class_type_info` and its `__si`/`__vmi` variants), sorted.
    typeinfo_vtable_binds: Vec<u64>,
}

impl<'a> Image<'a> {
    pub fn new(mut ranges: Vec<MappedRange<'a>>, pointer_size: u8, big_endian: bool) -> Self {
        ranges.sort_by_key(|range| range.vaddr);
        Image { ranges, pointer_size, big_endian, rebases: &[], typeinfo_vtable_binds: Vec::new() }
    }

    /// This image with its loader-resolved pointer fixups: chained rebases (sorted by location) and the
    /// locations bound to an Itanium typeinfo category vtable.
    pub fn with_fixups(mut self, rebases: &'a [(u64, u64)], mut typeinfo_vtable_binds: Vec<u64>) -> Self {
        typeinfo_vtable_binds.sort_unstable();
        self.rebases = rebases;
        self.typeinfo_vtable_binds = typeinfo_vtable_binds;
        self
    }

    fn binds_typeinfo_vtable(&self, va: u64) -> bool {
        self.typeinfo_vtable_binds.binary_search(&va).is_ok()
    }

    /// The range holding `va` and the offset into it. With overlapping ranges, the latest-starting one wins.
    fn locate(&self, va: u64) -> Option<(&MappedRange<'a>, usize)> {
        let index = self.ranges.partition_point(|range| range.vaddr <= va).checked_sub(1)?;
        let range = &self.ranges[index];
        let delta = va - range.vaddr;
        (delta < range.bytes.len() as u64).then_some((range, delta as usize))
    }

    fn read(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        let (range, offset) = self.locate(va)?;
        range.bytes.get(offset..offset.checked_add(len)?)
    }

    fn mapped(&self, va: u64) -> bool {
        self.locate(va).is_some()
    }

    fn read_u32(&self, va: u64) -> Option<u32> {
        let bytes: [u8; 4] = self.read(va, 4)?.try_into().ok()?;
        Some(if self.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    }

    fn read_pointer(&self, va: u64) -> Option<u64> {
        let bytes = self.read(va, usize::from(self.pointer_size))?;
        if let Ok(index) = self.rebases.binary_search_by_key(&va, |&(location, _)| location) {
            return Some(self.rebases[index].1);
        }
        let fold = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Some(if self.big_endian { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) })
    }

    /// NUL-terminated bytes at `va`, excluding the NUL, searching at most `max` bytes.
    fn read_cstr(&self, va: u64, max: usize) -> Option<&'a [u8]> {
        let (range, offset) = self.locate(va)?;
        let slice = &range.bytes[offset..];
        let end = slice.iter().take(max).position(|&byte| byte == 0)?;
        Some(&slice[..end])
    }

    fn pointer_width(&self) -> u64 {
        u64::from(self.pointer_size)
    }

    /// Visits each pointer-aligned position in every range, honouring a per-range probe budget.
    fn for_each_aligned(&self, stride: u64, min_len: u64, mut visit: impl FnMut(u64)) {
        for range in &self.ranges {
            let len = range.bytes.len() as u64;
            if len < min_len {
                continue;
            }
            let start = (stride - range.vaddr % stride) % stride;
            let mut offset = start;
            let mut budget = MAX_SCAN_POSITIONS;
            while offset + min_len <= len {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                visit(range.vaddr + offset);
                offset += stride;
            }
        }
    }
}

/// A virtual address `delta` bytes past `base`, or `None` on overflow. Record offsets are applied to
/// cross-referenced addresses read out of the image, so a crafted binary must not be able to wrap them.
fn va_at(base: u64, delta: u64) -> Option<u64> {
    base.checked_add(delta)
}

#[derive(Clone)]
struct ItaniumCandidate {
    vtable: u64,
    /// The vtable slot is bound to a typeinfo category vtable import, so its stored bytes are not an address.
    bound_vtable: bool,
    mangled: String,
    name: String,
}

/// Reads and validates the name string of an Itanium typeinfo record.
fn itanium_name(image: &Image, name_va: u64) -> Option<(String, String)> {
    let raw = image.read_cstr(name_va, MAX_NAME_BYTES)?;
    let raw = std::str::from_utf8(raw).ok()?;
    // GCC prefixes an internal-linkage type's name with `*` (compare by address); it is not part of the mangling.
    let raw = raw.strip_prefix('*').unwrap_or(raw);
    // Cheap pre-filter before demangling: a class typeinfo name is a length-prefixed (`4Base`), nested (`N...E`),
    // `std::` (`St9exception`) or local (`Z4mainE5Local`) mangling.
    let first = *raw.as_bytes().first()?;
    let shaped = first.is_ascii_digit() || first == b'N' || first == b'Z' || raw.starts_with("St");
    if !shaped || !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let demangled = crate::language::demangle(&format!("_ZTS{raw}"))?;
    let name = demangled.strip_prefix("typeinfo name for ")?;
    (!name.is_empty()).then(|| (raw.to_owned(), name.to_owned()))
}

/// Collects positions shaped like an Itanium typeinfo header `[vtable_ptr, name_ptr]`.
fn itanium_candidates(image: &Image) -> BTreeMap<u64, ItaniumCandidate> {
    let width = image.pointer_width();
    let mut candidates = BTreeMap::new();
    image.for_each_aligned(width, 2 * width, |address| {
        if candidates.len() >= MAX_RECORDS {
            return;
        }
        let Some(name_slot) = va_at(address, width) else {
            return;
        };
        let (Some(vtable), Some(name_raw)) = (image.read_pointer(address), image.read_pointer(name_slot)) else {
            return;
        };
        // 64-bit Darwin sets bit 63 of the typeinfo name pointer to flag a non-unique type name. The flagged
        // form is tried only after the plain one, since 32-bit images may genuinely live above 0x8000_0000.
        let non_unique = 1u64 << 63;
        let name = itanium_name(image, name_raw).or_else(|| {
            (image.pointer_size == 8 && name_raw & non_unique != 0)
                .then(|| itanium_name(image, name_raw & !non_unique))
                .flatten()
        });
        if let Some((mangled, name)) = name {
            let bound_vtable = image.binds_typeinfo_vtable(address);
            candidates.insert(address, ItaniumCandidate { vtable, bound_vtable, mangled, name });
        }
    });
    candidates
}

/// Whether `va` holds C string data: at least four printable ASCII bytes before a NUL. A vtable address point holds
/// code pointers, whose bytes never read that way (their high bytes are zero or non-printable).
fn is_string_data(image: &Image, va: u64) -> bool {
    image
        .read_cstr(va, MAX_NAME_BYTES)
        .is_some_and(|text| text.len() >= 4 && text.iter().all(|&byte| byte == b' ' || byte.is_ascii_graphic()))
}

/// Keeps candidates whose vtable pointer is an aligned, mapped address that is not string data, or is shared by
/// enough records to be a category vtable.
fn accept_itanium(image: &Image, candidates: BTreeMap<u64, ItaniumCandidate>) -> BTreeMap<u64, ItaniumCandidate> {
    let mut frequency: BTreeMap<u64, usize> = BTreeMap::new();
    for candidate in candidates.values() {
        *frequency.entry(candidate.vtable).or_default() += 1;
    }
    candidates
        .into_iter()
        .filter(|(_, candidate)| {
            if candidate.bound_vtable {
                return true;
            }
            let vtable = candidate.vtable;
            // A genuine typeinfo vtable pointer targets a vtable, never string data: a table of string pointers
            // (`{"des-ede3-cbc", "3des"}`) otherwise reads as `[vtable, name]` whenever the second name demangles.
            if vtable != 0 && (itanium_name(image, vtable).is_some() || is_string_data(image, vtable)) {
                return false;
            }
            (vtable != 0 && vtable.is_multiple_of(image.pointer_width()) && image.mapped(vtable))
                || frequency.get(&vtable).copied().unwrap_or(0) >= MIN_SHARED_VTABLE
        })
        .collect()
}

/// Base edges from a `__vmi_class_type_info` record, or `None` when the layout does not fully validate.
fn itanium_vmi_bases(image: &Image, address: u64, accepted: &BTreeMap<u64, ItaniumCandidate>) -> Option<Vec<String>> {
    let width = image.pointer_width();
    let count = image.read_u32(va_at(address, 2 * width + 4)?)?;
    if count == 0 || count as usize > MAX_BASES {
        return None;
    }
    let array = va_at(address, 2 * width + 8)?;
    let mut bases = Vec::with_capacity(count as usize);
    for index in 0..u64::from(count) {
        let entry = array.checked_add(index.checked_mul(2 * width)?)?;
        let base_ti = image.read_pointer(entry)?;
        bases.push(accepted.get(&base_ti)?.name.clone());
    }
    Some(bases)
}

/// Direct base-class names for an Itanium record, from its `__si`/`__vmi` inheritance variant.
fn itanium_bases(image: &Image, address: u64, accepted: &BTreeMap<u64, ItaniumCandidate>, own: &str) -> Vec<String> {
    let width = image.pointer_width();
    let single = va_at(address, 2 * width).and_then(|va| image.read_pointer(va)).and_then(|base| accepted.get(&base));
    if let Some(single) = single {
        return dedup_bases(vec![single.name.clone()], own);
    }
    match itanium_vmi_bases(image, address, accepted) {
        Some(bases) => dedup_bases(bases, own),
        None => Vec::new(),
    }
}

/// Direct bases' typeinfo addresses, and the primary base's: the single base of a `__si` record, or a `__vmi`
/// record's non-virtual base at offset 0 (whose vtable the class's own extends).
fn itanium_base_links(
    image: &Image,
    address: u64,
    accepted: &BTreeMap<u64, ItaniumCandidate>,
) -> (Vec<u64>, Option<u64>) {
    let width = image.pointer_width();
    let single =
        va_at(address, 2 * width).and_then(|va| image.read_pointer(va)).filter(|base| accepted.contains_key(base));
    if let Some(single) = single {
        return (vec![single], Some(single));
    }
    let Some(count) = va_at(address, 2 * width + 4).and_then(|va| image.read_u32(va)) else {
        return Default::default();
    };
    let Some(array) = va_at(address, 2 * width + 8) else { return Default::default() };
    if count == 0 || count as usize > MAX_BASES {
        return Default::default();
    }
    let mut bases = Vec::new();
    let mut primary = None;
    for index in 0..u64::from(count) {
        let Some(entry) = index.checked_mul(2 * width).and_then(|offset| array.checked_add(offset)) else { break };
        let Some(base) = image.read_pointer(entry).filter(|base| accepted.contains_key(base)) else {
            return Default::default();
        };
        let Some(flags) = va_at(entry, width).and_then(|va| image.read_pointer(va)) else { return Default::default() };
        // `__offset_flags`: bit 0 virtual, the offset from bit 8 up.
        if primary.is_none() && flags & 1 == 0 && flags >> 8 == 0 {
            primary = Some(base);
        }
        bases.push(base);
    }
    (bases, primary)
}

/// Recovers Itanium (ELF/Mach-O) classes from a mapped image.
pub fn recover_itanium(image: &Image) -> Vec<RttiClass> {
    let accepted = accept_itanium(image, itanium_candidates(image));
    let mut classes = Vec::new();
    for (&address, candidate) in &accepted {
        let bases = itanium_bases(image, address, &accepted, &candidate.name);
        let (base_type_infos, primary_base) = itanium_base_links(image, address, &accepted);
        let primary_base = primary_base.filter(|&base| base != address);
        let base_type_infos = base_type_infos.into_iter().filter(|&base| base != address).collect();
        classes.push(RttiClass {
            name: candidate.name.clone(),
            mangled: candidate.mangled.clone(),
            abi: "itanium",
            type_info: address,
            bases,
            source: "rtti_scan",
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: ClassDetail { base_type_infos, primary_base, ..ClassDetail::default() },
        });
        if classes.len() >= MAX_RECORDS {
            break;
        }
    }
    classes
}

/// Resolves an MSVC RTTI cross-reference: a full pointer for 32-bit (signature 0), an image-relative RVA for
/// 64-bit (signature 1).
fn msvc_resolve(signature: u32, image_base: u64, field: u32) -> u64 {
    // A wrapped address lands outside every mapped range, so the later read fails cleanly; never panics.
    if signature == 1 { image_base.saturating_add(u64::from(field)) } else { u64::from(field) }
}

/// Reads an MSVC `TypeDescriptor` and returns its raw `.?A...` name and the demangled class name.
fn msvc_type_descriptor(image: &Image, address: u64) -> Option<(String, String)> {
    let vftable = image.read_pointer(address)?;
    if vftable == 0 || !image.mapped(vftable) {
        return None;
    }
    let name_va = va_at(address, 2 * image.pointer_width())?;
    let raw = image.read_cstr(name_va, MAX_NAME_BYTES)?;
    let raw = std::str::from_utf8(raw).ok()?;
    if !raw.starts_with(".?A") || !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    // The RTTI type descriptor name demangles once reframed as a `??_R0` type-descriptor symbol.
    let demangled = crate::language::demangle(&format!("??_R0{}@8", &raw[1..]))?;
    let name = demangled.strip_suffix("::`RTTI Type Descriptor'")?;
    let name = strip_msvc_keyword(name);
    (!name.is_empty()).then(|| (raw.to_owned(), name.to_owned()))
}

fn strip_msvc_keyword(name: &str) -> &str {
    for keyword in ["class ", "struct ", "union ", "enum ", "coclass ", "cointerface "] {
        if let Some(rest) = name.strip_prefix(keyword) {
            return rest;
        }
    }
    name
}

/// One entry of an MSVC base class array: the class, and the array indices of its own direct bases.
struct HierarchyEntry {
    type_descriptor: u64,
    mangled: String,
    name: String,
    bases: Vec<usize>,
}

/// Every entry of an MSVC `ClassHierarchyDescriptor`'s base class array, or `None` when the hierarchy does not
/// validate. The array flattens the hierarchy in pre-order: entry 0 is the class itself and each
/// `BaseClassDescriptor` is followed by its own `numContainedBases` bases. An entry's direct bases are therefore
/// the entries reached from just after it by skipping each one's contained subtree, within its own subtree.
fn msvc_hierarchy(image: &Image, chd: u64, signature: u32, image_base: u64) -> Option<Vec<HierarchyEntry>> {
    let count = image.read_u32(va_at(chd, 8)?)?;
    if count == 0 || count as usize > MAX_BASES {
        return None;
    }
    let array = msvc_resolve(signature, image_base, image.read_u32(va_at(chd, 12)?)?);
    let mut entries = Vec::new();
    let mut contained = Vec::new();
    for index in 0..count {
        let slot = array.checked_add(u64::from(index).checked_mul(4)?)?;
        let descriptor = msvc_resolve(signature, image_base, image.read_u32(slot)?);
        let type_descriptor = msvc_resolve(signature, image_base, image.read_u32(descriptor)?);
        let below = image.read_u32(va_at(descriptor, 4)?)?;
        if below >= count - index {
            return None;
        }
        let (mangled, name) = msvc_type_descriptor(image, type_descriptor)?;
        entries.push(HierarchyEntry { type_descriptor, mangled, name, bases: Vec::new() });
        contained.push(below as usize);
    }
    for index in 0..entries.len() {
        let end = index + 1 + contained[index];
        let mut child = index + 1;
        while child < end {
            entries[index].bases.push(child);
            child += 1 + contained[child];
        }
    }
    Some(entries)
}

/// The class a Complete Object Locator at `address` describes, then every class in its hierarchy, each with its
/// own direct bases (source `rtti_base`).
fn msvc_locator_classes(image: &Image, address: u64) -> Option<Vec<RttiClass>> {
    let signature = image.read_u32(address)?;
    // x86 locators hold absolute pointers (signature 0) and x64 ones image-relative RVAs (signature 1).
    if signature != u32::from(image.pointer_size == 8) {
        return None;
    }
    let image_base = if signature == 1 {
        // The self RVA in a 64-bit locator recovers the image base without any external knowledge; a PE image
        // base is always 64 KiB aligned, which rejects most chance matches.
        let base = address.checked_sub(u64::from(image.read_u32(va_at(address, 20)?)?))?;
        if !base.is_multiple_of(0x1_0000) {
            return None;
        }
        base
    } else {
        0
    };
    let type_descriptor = msvc_resolve(signature, image_base, image.read_u32(va_at(address, 12)?)?);
    let hierarchy = msvc_resolve(signature, image_base, image.read_u32(va_at(address, 16)?)?);
    let (mangled, name) = msvc_type_descriptor(image, type_descriptor)?;
    let entries = msvc_hierarchy(image, hierarchy, signature, image_base)?;
    let record = |entry: &HierarchyEntry, mangled: String, name: String, type_info: u64, source| {
        let bases = entry.bases.iter().map(|&index| entries[index].name.clone()).collect();
        let bases = dedup_bases(bases, &name);
        RttiClass {
            name,
            mangled,
            abi: "msvc",
            type_info,
            bases,
            source,
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: ClassDetail::default(),
        }
    };
    let mut classes = vec![record(&entries[0], mangled, name, type_descriptor, "rtti_scan")];
    for entry in &entries[1..] {
        classes.push(record(entry, entry.mangled.clone(), entry.name.clone(), entry.type_descriptor, "rtti_base"));
    }
    Some(classes)
}

/// Recovers MSVC (PE) classes from a mapped image: each class with a complete object locator (`rtti_scan`), then
/// each class seen only as a base in those classes' hierarchies (`rtti_base`), such as an abstract interface or a
/// base whose vftable was never emitted.
pub fn recover_msvc(image: &Image) -> Vec<RttiClass> {
    let mut classes = Vec::new();
    let mut bases = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    // A 32-bit locator spans five dwords (signature..pClassDescriptor); a 64-bit one adds the self RVA.
    let locator_len = if image.pointer_size == 8 { 24 } else { 20 };
    image.for_each_aligned(4, locator_len, |address| {
        if classes.len() >= MAX_RECORDS {
            return;
        }
        if let Some(mut found) = msvc_locator_classes(image, address)
            && seen.insert(found[0].type_info)
        {
            classes.push(found.remove(0));
            if bases.len() < MAX_RECORDS {
                bases.extend(found);
            }
        }
    });
    for base in bases {
        if classes.len() >= MAX_RECORDS {
            break;
        }
        if seen.insert(base.type_info) {
            classes.push(base);
        }
    }
    classes
}

fn dedup_bases(bases: Vec<String>, own: &str) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    bases.into_iter().filter(|base| base != own && seen.insert(base.clone())).collect()
}

/// Builds a mapped image from a binary's file-backed data sections. RTTI records, type names and the vtables they
/// point to are data; code and other sections are left out, so they neither cost scan budget nor validate a
/// pointer.
fn build_image(binary: &Binary, pointer_size: u8) -> Image<'_> {
    let mut ranges = Vec::new();
    for section in &binary.sections {
        if !matches!(section.kind, SectionKind::Data | SectionKind::ReadOnlyData) || section.file_offset.is_none() {
            continue;
        }
        let len = section.file_size.min(section.size).min(MAX_SECTION_BYTES);
        if len == 0 || section.address.checked_add(len).is_none() {
            continue;
        }
        if let Some(bytes) = binary.read(section.address, len) {
            ranges.push(MappedRange { vaddr: section.address, bytes });
        }
    }
    // Typeinfo records start with a pointer to an ABI category vtable; in an image with chained fixups it is a
    // bind to the C++ runtime, never a stored address.
    let binds = binary
        .import_slots
        .iter()
        .filter(|slot| {
            let name = slot.name.strip_prefix('_').unwrap_or(&slot.name);
            name.starts_with("_ZTVN10__cxxabiv1") && name.ends_with("class_type_infoE")
        })
        .map(|slot| slot.address)
        .collect();
    // PE is always little-endian; Itanium images follow the loaded byte order.
    Image::new(ranges, pointer_size, binary.big_endian && binary.format != Format::Pe)
        .with_fixups(binary.rebases(), binds)
}

fn checked_pointer_size(format: Format, pointer_size: Option<u8>, mips64_n32: bool) -> Result<u8, RttiLimitation> {
    if !matches!(format, Format::Elf | Format::MachO | Format::Pe) {
        return Err(RttiLimitation::UnsupportedFormat(format));
    }
    let pointer_size = match pointer_size {
        None => return Err(RttiLimitation::UnknownPointerWidth),
        Some(width @ (4 | 8)) => width,
        Some(width) => return Err(RttiLimitation::UnsupportedPointerWidth(width)),
    };
    if mips64_n32 {
        return Err(RttiLimitation::UnsupportedMips64N32Abi);
    }
    Ok(pointer_size)
}

/// Most slots read from one vtable.
const MAX_VTABLE_SLOTS: usize = 1024;
/// Most vtables returned.
const MAX_VTABLES: usize = 65_536;

/// An Itanium primary vtable found through its RTTI: the class's own table, whose slots hold the class's virtual
/// methods (inherited ones included), each taking the object itself as `this`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItaniumVtable {
    /// The class, as [`RttiClass::name`].
    pub class: String,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub type_info: u64,
    /// The address point: slot 0, where an object's vptr points.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// Slot targets as `code` maps them (a Thumb pointer to its entry), up to the first word it rejects.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub slots: Vec<u64>,
    /// Slot targets `code` accepts after a zero word (a pure virtual or imported method, not relocated until the
    /// dynamic linker runs), read only up to the next vtable header or typeinfo reference, so the table's end is
    /// known, and up to the first other word `code` rejects. Their slot numbers are not kept.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "rampage_arch::hex::addresses")]
    pub later_slots: Vec<u64>,
    /// Every slot read, by number: `slots`, then a `None` for each zero word passed over, then `later_slots`.
    #[serde(skip)]
    pub numbered: Vec<Option<u64>>,
}

/// Zero slot words in a row a vtable may hold between methods: an abstract class's pure virtual methods, adjacent
/// and each zero until `__cxa_pure_virtual` is relocated. On a stripped ARM C++ application two find 32 tables one
/// misses; four or a thousand find no more than two.
const MAX_ZERO_SLOTS: usize = 2;

/// Primary vtables of `classes` in `image`: a word holding a class's typeinfo address, preceded by an offset-to-top
/// of zero and followed by at least one slot `code` accepts. Secondary tables (a non-zero offset-to-top), whose
/// slots are thunks that adjust `this`, are left out, as are a typeinfo's own base-class references (preceded by
/// its name pointer or flags, never zero).
pub fn itanium_vtables_in(
    image: &Image,
    classes: &[RttiClass],
    code: &dyn Fn(u64) -> Option<u64>,
) -> Vec<ItaniumVtable> {
    let by_type_info: BTreeMap<u64, &RttiClass> =
        classes.iter().filter(|class| class.abi == "itanium").map(|class| (class.type_info, class)).collect();
    if by_type_info.is_empty() {
        return Vec::new();
    }
    let width = image.pointer_width();
    // Words holding a typeinfo's address: every vtable header's (primary and secondary) and a typeinfo's base
    // references. A word before one is the latest a table that holds it can end at.
    let mut references = Vec::new();
    image.for_each_aligned(width, width, |position| {
        if image.read_pointer(position).is_some_and(|value| by_type_info.contains_key(&value)) {
            references.push(position);
        }
    });
    references.sort_unstable();
    let mut found = Vec::new();
    image.for_each_aligned(width, 3 * width, |position| {
        if found.len() >= MAX_VTABLES {
            return;
        }
        let Some(class) = image.read_pointer(position).and_then(|value| by_type_info.get(&value)) else { return };
        let Some(top) = position.checked_sub(width) else { return };
        if image.read_pointer(top) != Some(0) {
            return;
        }
        let Some(address) = va_at(position, width) else { return };
        // The next header's offset-to-top word (or the next typeinfo reference) bounds the table.
        let bound = references
            .get(references.partition_point(|&reference| reference <= position))
            .and_then(|&next| next.checked_sub(width))
            .filter(|&end| end.saturating_sub(address) / width <= MAX_VTABLE_SLOTS as u64);
        let mut slots = Vec::new();
        let mut later_slots = Vec::new();
        let mut numbered = Vec::new();
        let mut refused = false;
        let mut zero_before = 0usize;
        let mut at = address;
        for _ in 0..MAX_VTABLE_SLOTS {
            if bound.is_some_and(|end| at >= end) {
                break;
            }
            let Some(word) = image.read_pointer(at) else { break };
            match code(word) {
                Some(target) if refused => {
                    later_slots.push(target);
                    numbered.push(Some(target));
                }
                Some(target) => {
                    slots.push(target);
                    numbered.push(Some(target));
                }
                // Only a short run of zero words between methods (pure virtual or imported methods, not
                // relocated yet) is passed over: a longer one, or any other word that is no code pointer, is data
                // past the table's end.
                None if bound.is_some() && word == 0 && zero_before < MAX_ZERO_SLOTS => {
                    refused = true;
                    zero_before += 1;
                    numbered.push(None);
                    let Some(next) = va_at(at, width) else { break };
                    at = next;
                    continue;
                }
                None => break,
            }
            zero_before = 0;
            let Some(next) = va_at(at, width) else { break };
            at = next;
        }
        // Zero words after the last method are past the table, or slots nothing tells from it.
        while numbered.last() == Some(&None) {
            numbered.pop();
        }
        if !slots.is_empty() || !later_slots.is_empty() {
            found.push(ItaniumVtable {
                class: class.name.clone(),
                type_info: class.type_info,
                address,
                slots,
                later_slots,
                numbered,
            });
        }
    });
    found
}

/// [`itanium_vtables_in`] over `binary`'s file-backed data; empty for PE images (see `classes::msvc_vftables`) and
/// for those [`recover`] does not inspect.
pub fn itanium_vtables(
    binary: &Binary,
    classes: &[RttiClass],
    code: &dyn Fn(u64) -> Option<u64>,
) -> Vec<ItaniumVtable> {
    let Ok(pointer_size) =
        checked_pointer_size(binary.format, binary.arch.default_pointer_size(), crate::classes::is_mips64_n32(binary))
    else {
        return Vec::new();
    };
    if binary.format == Format::Pe {
        return Vec::new();
    }
    itanium_vtables_in(&build_image(binary, pointer_size), classes, code)
}

/// Recovers classes from bounded, file-backed RTTI data, independent of symbols.
///
/// `Err` means the source was not admitted for inspection. `Ok`, including an empty vector, is a result
/// over the existing bounded mapped-data view, not completeness or source/layout proof. No eligible ranges
/// is an empty scan. Existing malformed-record skips and scan budgets are unchanged.
pub fn recover(binary: &Binary) -> Result<Vec<RttiClass>, RttiLimitation> {
    let pointer_size =
        checked_pointer_size(binary.format, binary.arch.default_pointer_size(), crate::classes::is_mips64_n32(binary))?;
    let image = build_image(binary, pointer_size);
    Ok(if binary.format == Format::Pe { recover_msvc(&image) } else { recover_itanium(&image) })
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn primary_vtables_are_found_by_their_typeinfo_and_end_at_the_first_non_code_slot() {
        let words: [u64; 12] = [
            0,               // 0x1000 offset-to-top
            0x2000,          // 0x1008 typeinfo
            0x5000,          // 0x1010 slot 0 (the address point)
            0x5010,          // 0x1018 slot 1
            0,               // 0x1020 next table's offset-to-top: ends the slots
            0x2000,          // 0x1028 typeinfo, but its slot is no code
            0x9999,          // 0x1030
            (-16i64) as u64, // 0x1038 a secondary table
            0x2000,          // 0x1040
            0x5020,          // 0x1048
            0x3000,          // 0x1050 a derived typeinfo's name pointer
            0x2000,          // 0x1058 its base reference
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).chain([0u8; 8]).collect();
        let image = Image::new(vec![MappedRange { vaddr: 0x1000, bytes: &bytes }], 8, false);
        let class = RttiClass {
            name: "ns::Node".to_owned(),
            mangled: "N2ns4NodeE".to_owned(),
            abi: "itanium",
            type_info: 0x2000,
            bases: Vec::new(),
            source: "rtti_scan",
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: ClassDetail::default(),
        };
        let code = |address: u64| (0x5000..0x6000).contains(&address).then_some(address);
        let tables = itanium_vtables_in(&image, &[class], &code);
        assert_eq!(tables.len(), 1, "{tables:?}");
        assert_eq!(tables[0].address, 0x1010);
        assert_eq!(tables[0].slots, vec![0x5000, 0x5010]);
        assert_eq!(tables[0].class, "ns::Node");
    }

    /// Fourth field run: a stripped ARM library's slots stopped at the first word not yet relocated (a pure virtual
    /// or imported method), so the virtual methods after it were never seeded.
    #[test]
    fn slots_after_a_refused_word_are_read_up_to_the_next_header() {
        let words: [u32; 14] = [
            0,      // 0x1000 offset-to-top
            0x2000, // 0x1004 typeinfo
            0x5001, // 0x1008 slot 0
            0,      // 0x100c slot 1: zero until relocated
            0x5021, // 0x1010 slot 2
            0x5040, // 0x1014 slot 3
            0,      // 0x1018 next table's offset-to-top: the bound
            0x3000, // 0x101c its typeinfo
            0x5061, // 0x1020 slot 0
            0x7777, // 0x1024 a nonzero word that is no code pointer: data, ending the table
            0x5081, // 0x1028
            0,      // 0x102c
            0,      // 0x1030 a later table's offset-to-top
            0x2000, // 0x1034 its typeinfo, bounding B's table
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let image = Image::new(vec![MappedRange { vaddr: 0x1000, bytes: &bytes }], 4, false);
        let class = |name: &str, type_info| RttiClass {
            name: name.to_owned(),
            mangled: name.to_owned(),
            abi: "itanium",
            type_info,
            bases: Vec::new(),
            source: "rtti_scan",
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: ClassDetail::default(),
        };
        let code = |raw: u64| (0x5000..0x6000).contains(&raw).then_some(raw & !1);
        let tables = itanium_vtables_in(&image, &[class("A", 0x2000), class("B", 0x3000)], &code);
        assert_eq!(tables.len(), 2, "{tables:?}");
        assert_eq!(
            (tables[0].slots.as_slice(), tables[0].later_slots.as_slice()),
            (&[0x5000][..], &[0x5020, 0x5040][..])
        );
        assert_eq!((tables[1].slots.as_slice(), tables[1].later_slots.as_slice()), (&[0x5060][..], &[][..]));
    }

    #[test]
    fn three_zero_slots_or_a_zero_with_no_bound_end_the_table() {
        let words: [u32; 12] = [
            0,      // 0x1000 offset-to-top
            0x2000, // 0x1004 typeinfo
            0x5001, // 0x1008 slot 0
            0,      // 0x100c
            0,      // 0x1010
            0,      // 0x1014 a third zero in a row: data, ending the table
            0x5021, // 0x1018
            0,      // 0x101c next table's offset-to-top
            0x3000, // 0x1020 its typeinfo; no reference follows, so B's table has no bound
            0x5061, // 0x1024 slot 0
            0,      // 0x1028 a zero with no bound ends the table
            0x5081, // 0x102c
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let image = Image::new(vec![MappedRange { vaddr: 0x1000, bytes: &bytes }], 4, false);
        let class = |name: &str, type_info| RttiClass {
            name: name.to_owned(),
            mangled: name.to_owned(),
            abi: "itanium",
            type_info,
            bases: Vec::new(),
            source: "rtti_scan",
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: ClassDetail::default(),
        };
        let code = |raw: u64| (0x5000..0x6000).contains(&raw).then_some(raw & !1);
        let tables = itanium_vtables_in(&image, &[class("A", 0x2000), class("B", 0x3000)], &code);
        assert_eq!(tables.len(), 2, "{tables:?}");
        assert_eq!((tables[0].slots.as_slice(), tables[0].later_slots.as_slice()), (&[0x5000][..], &[][..]));
        assert_eq!((tables[1].slots.as_slice(), tables[1].later_slots.as_slice()), (&[0x5060][..], &[][..]));
    }

    #[test]
    fn unknown_pointer_width_cannot_inherit_a_machine_address_width() {
        assert_eq!(checked_pointer_size(Format::Elf, None, false), Err(RttiLimitation::UnknownPointerWidth));
        for width in [0, 1, 2, 16] {
            assert_eq!(
                checked_pointer_size(Format::Elf, Some(width), false),
                Err(RttiLimitation::UnsupportedPointerWidth(width)),
            );
        }
        assert_eq!(checked_pointer_size(Format::Elf, Some(4), false), Ok(4));
        assert_eq!(checked_pointer_size(Format::MachO, Some(8), false), Ok(8));
        assert_eq!(checked_pointer_size(Format::Pe, Some(4), false), Ok(4));
    }

    #[test]
    fn unsupported_format_and_abi_are_distinct_from_an_empty_scan() {
        assert_eq!(
            checked_pointer_size(Format::Snapshot, Some(8), false),
            Err(RttiLimitation::UnsupportedFormat(Format::Snapshot)),
        );
        assert_eq!(checked_pointer_size(Format::Elf, Some(8), true), Err(RttiLimitation::UnsupportedMips64N32Abi),);
    }
}
