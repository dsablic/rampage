use rampage_decompiler::{MemoryRegion, has_reviewed_raw_c_model};
use rampage_loaders::{Binary, Format, RawRegionKind};

use crate::ApiError;

/// Exactly the admitted Raw regions, each with its kind's permissions: code `r-x` (`rwx` when the program writes
/// it, [`rampage_loaders::RawRegionInfo::writable`]), constant data `r--`, RAM `rw-` (zero-filled when it has no
/// bytes). Nothing else, in no other space, is mapped.
fn raw_regions(binary: &Binary) -> Result<Vec<MemoryRegion<'_>>, ApiError> {
    let identity = binary.raw_interpretation_identity().map_err(|error| ApiError::Invalid(error.to_string()))?;
    let raw = binary
        .raw_code_image()
        .filter(|_| identity.is_some())
        .ok_or_else(|| ApiError::Invalid("Raw native memory requires retained admission facts".into()))?;
    let profile = raw.profile();
    // The native ARM profiles (Cortex-M Thumb, A32) decompile through ARM:LE:32:v8 with its reviewed `default` C
    // model, like ARM ELF.
    if !profile.native_decoder() && !has_reviewed_raw_c_model(profile.language_id()) {
        return Err(ApiError::Unavailable(format!("no reviewed C model for {}", profile.language_id())));
    }
    let bytes = binary.image_bytes();
    if bytes.len() as u64 != raw.backed_bytes() {
        return Err(ApiError::Invalid("Raw code bytes disagree with the admitted mapping".into()));
    }
    raw.regions()
        .iter()
        .map(|region| {
            let bytes = bytes
                .get(region.data_range())
                .ok_or_else(|| ApiError::Invalid("Raw region bytes disagree with the admitted mapping".into()))?;
            Ok(MemoryRegion {
                base: region.base_address,
                bytes,
                size: region.length,
                readable: true,
                writable: region.writable,
                executable: region.kind == RawRegionKind::Code,
            })
        })
        .collect()
}

/// [`regions`] and a writable, zero-filled region for each typed peripheral the image does not map, so its struct
/// global has memory to live in. Writable, its registers never fold to constants.
pub(super) fn regions_with_peripherals<'a>(
    binary: &'a Binary,
    annotations: &crate::annotations::Annotations,
) -> Result<Vec<MemoryRegion<'a>>, ApiError> {
    let mut regions = regions(binary)?;
    for peripheral in super::peripheral_typing(binary, annotations).into_iter().filter(|typed| typed.unmapped) {
        regions.push(MemoryRegion {
            base: peripheral.base,
            bytes: &[],
            size: peripheral.size,
            readable: true,
            writable: true,
            executable: false,
        });
    }
    Ok(regions)
}

pub(super) fn regions(binary: &Binary) -> Result<Vec<MemoryRegion<'_>>, ApiError> {
    if binary.format == Format::Raw || binary.raw_code_image().is_some() {
        return raw_regions(binary);
    }
    let mut regions = Vec::new();
    for segment in &binary.segments {
        if segment.size == 0 || !(segment.perms.read || segment.perms.execute) {
            continue;
        }
        let region = |base, bytes, size| MemoryRegion {
            base,
            bytes,
            size,
            readable: segment.perms.read,
            writable: segment.perms.write,
            executable: segment.perms.execute,
        };
        let bytes = match binary.relocated_segment(segment.address) {
            _ if segment.file_size == 0 => &[][..],
            Some(relocated) => relocated,
            None => binary.read_to_segment_end(segment.address).unwrap_or(&[]),
        };
        let zero_fill = binary.format != Format::Snapshot;
        if bytes.len() as u64 == segment.file_size {
            let size = if zero_fill { segment.size } else { segment.file_size };
            if size != 0 {
                regions.push(region(segment.address, bytes, size));
            }
            continue;
        }
        if !bytes.is_empty() {
            regions.push(region(segment.address, bytes, bytes.len() as u64));
        }
        if segment.file_size < segment.size && zero_fill {
            let base = segment
                .address
                .checked_add(segment.file_size)
                .ok_or_else(|| ApiError::Invalid("zero-fill mapping overflows".to_owned()))?;
            regions.push(region(base, &[], segment.size - segment.file_size));
        }
    }
    Ok(regions)
}

#[cfg(test)]
mod raw_tests {
    use super::regions;
    use rampage_loaders::{Binary, RawCodeOptions, RawProfile};

    fn binary(profile: RawProfile) -> Binary {
        let input = RawCodeOptions {
            profile,
            base: 0x1000,
            entry: None,
            seeds: vec![],
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        Binary::from_raw_code(vec![0; 4], input).unwrap()
    }

    #[test]
    fn raw_maps_exactly_the_admitted_code_range_for_reviewed_c_models() {
        for profile in [RawProfile::Msp430, RawProfile::Avr8] {
            let binary = binary(profile);
            let regions = regions(&binary).unwrap();
            assert_eq!(regions.len(), 1);
            let region = &regions[0];
            assert_eq!((region.base, region.size, region.bytes), (0x1000, 4, &[0u8; 4][..]));
            assert!(region.readable && region.executable && !region.writable);
            // Backing-source digests stay refused for owned Raw bytes.
            let project = crate::Project::new(binary);
            assert!(crate::debug_layout_import::image_digest(&project).is_err());
        }
    }

    #[test]
    fn raw_without_a_reviewed_c_model_refuses_by_profile() {
        let binary = binary(RawProfile::Mos6502);
        let Err(error) = regions(&binary) else { panic!("6502 has no reviewed C model") };
        assert!(matches!(error, crate::ApiError::Unavailable(_)), "{error:?}");
        assert_eq!(error.to_string(), "no reviewed C model for 6502:LE:16:default");
    }

    #[test]
    fn edited_raw_loader_fields_refuse_native_memory() {
        let mut binary = binary(RawProfile::Msp430);
        binary.segments[0].address = 0x2000;
        assert!(matches!(regions(&binary), Err(crate::ApiError::Invalid(_))));
    }
}
