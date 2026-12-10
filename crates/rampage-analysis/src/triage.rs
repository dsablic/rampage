//! A first look at a binary: hashes, entropy, overlay, and hints of packing or weak hardening.

use md5::{Digest, Md5};
use rampage_loaders::{Binary, Details, Embedded, Format, SectionKind};
use serde::Serialize;

use crate::code_integrity::{self, CodeRegion};
use sha1::Sha1;
use sha2::Sha256;

/// Points in the entropy profile across the image.
const PROFILE_POINTS: usize = 64;
/// Entropy (bits per byte) above which code or data is likely compressed or encrypted.
const HIGH_ENTROPY: f64 = 7.2;

#[derive(Debug, Clone, Serialize)]
pub struct Triage {
    /// The image: the whole file, one slice of a universal binary, or an image embedded in a larger file.
    pub image_size: u64,
    pub image_hashes: Hashes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_identity: Option<crate::capture_identity::CaptureIdentity>,
    /// Where the image lies in the outer file, when it was opened at an offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded: Option<Embedded>,
    /// The whole file's size and hashes, when the image is part of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_hashes: Option<Hashes>,
    /// Shannon entropy of the image in bits per byte (0-8).
    pub entropy: f64,
    /// Entropy of consecutive equal slices of the image, for spotting packed or encrypted regions.
    pub entropy_profile: Vec<f64>,
    pub sections: Vec<SectionTriage>,
    /// Code regions judged encrypted or packed, with the entropy and decode evidence for each (see
    /// [`crate::code_integrity`]). Discovery does not explore them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub encrypted_or_packed_code: Vec<CodeRegion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay: Option<OverlayTriage>,
    /// The PE import hash (pefile's algorithm), which groups samples built from the same import table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imphash: Option<String>,
    pub details: Details,
    /// Observations worth a closer look: packing, unusual layout, missing hardening.
    pub hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionTriage {
    pub name: String,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub size: u64,
    /// Bytes present in the file (zero for uninitialized data).
    pub file_size: u64,
    pub kind: SectionKind,
    /// `rwx` permissions of the containing segment.
    pub perms: String,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverlayTriage {
    /// Offset within the image (the slice, for a universal binary).
    pub offset: u64,
    /// Offset within the whole file.
    pub file_offset: u64,
    pub size: u64,
    pub entropy: f64,
}

/// Shannon entropy in bits per byte, rounded to two decimals.
pub fn entropy(bytes: &[u8]) -> f64 {
    // max(0.0) turns a rounded -0.0 into 0.0.
    ((rampage_loaders::shannon_entropy(bytes) * 100.0).round() / 100.0).max(0.0)
}

fn hashes(bytes: &[u8]) -> Hashes {
    let ((md5, sha1), sha256) = rayon::join(
        || {
            rayon::join(
                || rampage_arch::hex::bytes(&Md5::digest(bytes)),
                || rampage_arch::hex::bytes(&Sha1::digest(bytes)),
            )
        },
        || rampage_arch::hex::bytes(&Sha256::digest(bytes)),
    );
    Hashes { md5, sha1, sha256 }
}

/// Section names that well-known packers and protectors leave behind.
const PACKER_SECTIONS: [(&str, &str); 17] = [
    ("__povertext", "a PACE-style protection wrapper"),
    ("__poverdata", "a PACE-style protection wrapper"),
    ("__pbootstrap", "a PACE-style protection wrapper"),
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    ("UPX2", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".petite", "Petite"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".nsp0", "NsPack"),
    (".enigma1", "Enigma"),
];

/// [`triage_with_code`], judging code regions with the binary's own decoder.
pub fn triage(binary: &Binary) -> Triage {
    triage_with_code(binary, &code_integrity::assess(binary, || binary.decoder()))
}

/// The first look at `binary`, with `regions` from [`code_integrity::assess`] (measured with whichever decoder the
/// caller analyses with).
pub fn triage_with_code(binary: &Binary, regions: &[CodeRegion]) -> Triage {
    let image = binary.image_bytes();
    let file = binary.file_bytes();
    let sliced = image.len() != file.len();
    let ((image_hashes, file_hashes), (image_entropy, entropy_profile)) = rayon::join(
        || (hashes(image), sliced.then(|| hashes(file))),
        || {
            // Exactly PROFILE_POINTS slices (fewer only for images smaller than that), split as evenly as possible.
            let points = PROFILE_POINTS.min(image.len());
            let slice = |i: usize| &image[i * image.len() / points..(i + 1) * image.len() / points];
            (entropy(image), (0..points).map(|i| entropy(slice(i))).collect())
        },
    );

    let sections: Vec<SectionTriage> = binary
        .sections
        .iter()
        .map(|section| {
            // Measure what the file stores for the section: nothing for zero-fill sections.
            let bytes = binary.section_file_bytes(section).unwrap_or_default();
            // ELF sections that are not loaded (symbol and string tables) have address 0.
            let loaded = section.address != 0 || binary.format != Format::Elf;
            let perms = binary.segment_containing(section.address).filter(|_| loaded).map(|segment| segment.perms);
            let perms = perms.unwrap_or_default().to_string();
            SectionTriage {
                name: section.name.clone(),
                address: section.address,
                size: section.size,
                file_size: bytes.len() as u64,
                kind: section.kind,
                perms,
                entropy: entropy(bytes),
            }
        })
        .collect();
    let overlay = binary.overlay.map(|overlay| OverlayTriage {
        offset: overlay.offset,
        file_offset: overlay.file_offset,
        size: overlay.size,
        entropy: entropy(&image[overlay.offset as usize..][..overlay.size as usize]),
    });

    let mut triage = Triage {
        image_size: image.len() as u64,
        image_hashes,
        capture_identity: crate::capture_identity::capture_identity(binary),
        embedded: binary.embedded,
        file_size: sliced.then_some(file.len() as u64),
        file_hashes,
        entropy: image_entropy,
        entropy_profile,
        sections,
        encrypted_or_packed_code: regions.iter().filter(|region| region.verdict.is_some()).cloned().collect(),
        overlay,
        imphash: match &binary.details {
            Details::Pe(pe) => pe.imphash.clone(),
            _ => None,
        },
        details: binary.details.clone(),
        hints: Vec::new(),
    };
    triage.hints = hints(binary, &triage);
    triage
}

/// What a section's entropy suggests: packing for a code section, compressed or encrypted contents for a large data
/// section, nothing otherwise.
fn entropy_hint(section: &SectionTriage, structured: Option<StructuredWords>) -> Option<String> {
    if section.entropy <= HIGH_ENTROPY {
        return None;
    }
    // A section's own kind decides: ARM and older x86 links map .rodata into the executable segment, whose
    // permissions say nothing about what the section holds. Permissions decide for a section of no kind, and for
    // data in a writable and executable segment, where a packer's stub unpacks its payload.
    let executable = match section.kind {
        SectionKind::Code => true,
        SectionKind::Other => section.perms.contains('x'),
        _ => section.perms == "rwx",
    };
    if executable && section.file_size >= 512 {
        return Some(format!(
            "code section {} has entropy {:.2}: packed or encrypted code is likely",
            section.name, section.entropy
        ));
    }
    let large_data =
        matches!(section.kind, SectionKind::ReadOnlyData | SectionKind::Data) && section.file_size >= LARGE_DATA;
    if let Some(words) = structured.filter(|words| large_data && words.share() >= STRUCTURED_SHARE) {
        return Some(format!(
            "data section {} ({} bytes) has entropy {:.2}, but {}% of its 32-bit words read as float constants \
             ({}%), text ({}%) or addresses in the image ({}%): tables of numbers and names (coefficients, \
             lookup curves, vtables), not compressed data",
            section.name,
            section.file_size,
            section.entropy,
            (words.share() * 100.0).round(),
            words.percent(words.floats),
            words.percent(words.text),
            words.percent(words.addresses),
        ));
    }
    large_data.then(|| {
        format!(
            "data section {} ({} bytes) has entropy {:.2}: it holds compressed or encrypted data (embedded \
                 files, assets, tables) and is not marked as code; file_layout or carve over its file range finds \
                 what is inside",
            section.name, section.file_size, section.entropy
        )
    })
}

/// Share of a data section's words that, read as float constants, text or image addresses, make its high entropy
/// a table's rather than compressed data's. Random bytes give about a fifth (mostly the float range).
const STRUCTURED_SHARE: f64 = 0.6;

/// A data section's 32-bit words by what they read as, over an evenly spread sample.
#[derive(Debug, Clone, Copy, Default)]
struct StructuredWords {
    words: usize,
    floats: usize,
    text: usize,
    addresses: usize,
}

impl StructuredWords {
    /// Words sampled at most.
    const SAMPLE: usize = 1 << 18;

    /// The counts with words read in the image's own data byte order: a big-endian image's tables read as noise
    /// little-endian.
    fn of(bytes: &[u8], big_endian: bool, mapped: impl Fn(u64) -> bool) -> Self {
        Self::read(bytes, &mapped, if big_endian { u32::from_be_bytes } else { u32::from_le_bytes })
    }

    fn read(bytes: &[u8], mapped: &impl Fn(u64) -> bool, order: fn([u8; 4]) -> u32) -> Self {
        let words = bytes.len() / 4;
        let step = words.div_ceil(Self::SAMPLE).max(1);
        let mut counts = Self::default();
        for index in (0..words).step_by(step) {
            let chunk: [u8; 4] = bytes[index * 4..index * 4 + 4].try_into().unwrap_or_default();
            let word = order(chunk);
            counts.words += 1;
            if chunk.iter().all(|&byte| byte == 0 || byte == b'\n' || (0x20..0x7f).contains(&byte)) && word != 0 {
                counts.text += 1;
            } else if word & 0x7fff_ffff == 0 || (100..=154).contains(&((word >> 23) & 0xff)) {
                // Zero or |x| in about 1e-8..1e8: a constant a program would hold.
                counts.floats += 1;
            } else if mapped(u64::from(word)) {
                counts.addresses += 1;
            }
        }
        counts
    }

    fn share(self) -> f64 {
        (self.floats + self.text + self.addresses) as f64 / self.words.max(1) as f64
    }

    fn percent(self, part: usize) -> f64 {
        (part as f64 * 100.0 / self.words.max(1) as f64).round()
    }
}

/// The size from which a data section's high entropy is worth a hint.
const LARGE_DATA: u64 = 64 << 10;

fn hints(binary: &Binary, triage: &Triage) -> Vec<String> {
    let mut hints = Vec::new();
    if let Some(embedded) = binary.embedded {
        hints.push(format!(
            "embedded image at offset {:#x} of a {}-byte file: the image hashes cover only the image",
            embedded.offset, embedded.file_size
        ));
        if embedded.trailing > 0 {
            hints.push(format!(
                "{} bytes follow the image in the outer file and were not examined; an image length of {:#x} \
                 (--image-length, or image_length over MCP) takes them in as overlay",
                embedded.trailing,
                embedded.size + embedded.trailing
            ));
        }
    }
    for region in &triage.encrypted_or_packed_code {
        hints.push(format!(
            "code is likely encrypted or packed, so it was not explored for functions: {}",
            region.explain()
        ));
    }
    for section in &triage.sections {
        let end = section.address.saturating_add(section.size);
        let judged =
            triage.encrypted_or_packed_code.iter().any(|region| (section.address..end).contains(&region.address));
        if !judged {
            let structured = (section.entropy > HIGH_ENTROPY && section.file_size >= LARGE_DATA)
                .then(|| {
                    binary
                        .sections
                        .iter()
                        .find(|found| found.address == section.address && found.name == section.name)
                        .and_then(|found| binary.section_file_bytes(found))
                })
                .flatten()
                .map(|bytes| {
                    let big_endian = binary.target().data_big_endian;
                    StructuredWords::of(bytes, big_endian, |word| binary.segment_containing(word).is_some())
                });
            hints.extend(entropy_hint(section, structured));
        }
        // Mach-O object files put every section in one rwx segment by convention.
        let object_file = matches!(&binary.details, Details::MachO(macho) if macho.file_type == "object");
        if section.perms == "rwx" && !object_file {
            hints.push(format!("section {} is writable and executable", section.name));
        }
        if let Some((_, packer)) = PACKER_SECTIONS.iter().find(|(name, _)| *name == section.name) {
            hints.push(format!("section {} is typical of {packer}", section.name));
        }
    }
    if let Some(entry) = binary.entry
        && !binary.is_code(entry)
    {
        hints.push(format!("entry point {entry:#x} lies outside the code sections"));
    }
    if let Some(overlay) = &triage.overlay {
        hints.push(format!(
            "{} bytes of overlay data at file offset {:#x} (entropy {:.2})",
            overlay.size, overlay.file_offset, overlay.entropy
        ));
    }
    match &binary.details {
        Details::Pe(details) => {
            let has = |name| details.characteristics.contains(&name);
            // .NET assemblies import only mscoree, and EFI images import nothing by design.
            let firmware = details.subsystem.starts_with("efi");
            let unreadable = binary.warnings.iter().any(|warning| warning.contains("import table"));
            if binary.imports.len() < 10 && !details.dotnet && !firmware && !unreadable {
                hints.push(format!("only {} imports: packers resolve the rest at run time", binary.imports.len()));
            }
            if details.dotnet {
                hints.push(".NET assembly: the code is IL in the CLR metadata, not native instructions".to_owned());
            }
            if !has("aslr") && !firmware {
                hints.push("no ASLR (DYNAMIC_BASE not set)".to_owned());
            }
            if !has("dep") && !firmware {
                hints.push("no DEP (NX_COMPAT not set)".to_owned());
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            if u64::from(details.timestamp) > now {
                hints.push(format!(
                    "link timestamp {} lies in the future: a reproducible-build hash or a forged date",
                    details.timestamp_utc
                ));
            }
        }
        Details::Elf(details) => {
            if !details.nx && details.kind != "relocatable" {
                hints.push("executable stack (no PT_GNU_STACK, or it is executable)".to_owned());
            }
            if details.relro == "none" && details.kind != "relocatable" {
                hints.push("no RELRO".to_owned());
            }
            if details.stripped {
                hints.push("stripped: no symbol table".to_owned());
            }
        }
        Details::MachO(details) => {
            if details.flags.contains(&"allow_stack_execution") {
                hints.push("executable stack allowed (MH_ALLOW_STACK_EXECUTION)".to_owned());
            }
            if details.encrypted {
                hints.push("encrypted (LC_ENCRYPTION_INFO cryptid set): code is unreadable until decrypted".to_owned());
            }
            if !details.code_signature && details.file_type != "object" {
                hints.push("not code signed".to_owned());
            }
        }
        Details::None => {}
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entropy_hint_of(section: &SectionTriage) -> Option<String> {
        entropy_hint(section, None)
    }

    /// Fourth field run: an 8.6 MB `.rodata` of float tables, RTTI names and vtables was called compressed.
    #[test]
    fn float_tables_are_not_called_compressed() {
        let section = SectionTriage {
            name: ".rodata".to_owned(),
            address: 0x1000,
            size: 1 << 20,
            file_size: 1 << 20,
            kind: SectionKind::ReadOnlyData,
            perms: "r--".to_owned(),
            entropy: 7.25,
        };
        let floats: Vec<u8> = (0..4096).flat_map(|i| (0.001f32 * i as f32 + 0.37).to_le_bytes()).collect();
        let words = StructuredWords::of(&floats, false, |_| false);
        let hint = entropy_hint(&section, Some(words)).unwrap();
        assert!(hint.contains("float constants") && !hint.contains("compressed or encrypted"), "{hint}");
        // Pseudo-random bytes stay compressed data.
        let mut state = 0x1234_5678u32;
        let noise: Vec<u8> = (0..16384)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let words = StructuredWords::of(&noise, false, |_| false);
        assert!(words.share() < STRUCTURED_SHARE, "{words:?}");
        assert!(entropy_hint(&section, Some(words)).unwrap().contains("compressed or encrypted"));
        // A big-endian image's float table reads as structured in its own byte order.
        let big: Vec<u8> = (0..4096).flat_map(|i| (0.001f32 * i as f32 + 0.37).to_be_bytes()).collect();
        let little = StructuredWords::of(&big, false, |_| false);
        assert!(little.share() < STRUCTURED_SHARE, "{little:?}");
        let words = StructuredWords::of(&big, true, |_| false);
        assert!(words.share() >= STRUCTURED_SHARE, "{words:?}");
    }

    /// Field gap: an ARM program's .rodata, in the r-x segment, was called packed code for its compressed assets.
    #[test]
    fn a_section_kind_decides_between_packed_code_and_compressed_data() {
        let section = |name: &str, kind, perms: &str| SectionTriage {
            name: name.to_owned(),
            address: 0x1000,
            size: 1 << 20,
            file_size: 1 << 20,
            kind,
            perms: perms.to_owned(),
            entropy: 7.5,
        };
        let rodata = entropy_hint_of(&section(".rodata", SectionKind::ReadOnlyData, "r-x")).unwrap();
        assert!(rodata.starts_with("data section .rodata") && !rodata.contains("packed"), "{rodata}");
        // Review: data in an rwx segment is where a packer unpacks: still a packing signal.
        assert!(entropy_hint_of(&section(".data", SectionKind::Data, "rwx")).unwrap().contains("packed"));
        assert!(entropy_hint_of(&section(".text", SectionKind::Code, "r-x")).unwrap().contains("packed"));
        assert!(entropy_hint_of(&section("seg", SectionKind::Other, "r-x")).unwrap().contains("packed"));
        assert_eq!(entropy_hint_of(&section("seg", SectionKind::Other, "rw-")), None);
        assert_eq!(
            entropy_hint_of(&SectionTriage { entropy: 6.0, ..section(".text", SectionKind::Code, "r-x") }),
            None
        );
    }

    #[test]
    fn entropy_spans_zero_to_eight_bits() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        assert_eq!(entropy(&[0, 1, 0, 1]), 1.0);
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(entropy(&all), 8.0);
    }
}
