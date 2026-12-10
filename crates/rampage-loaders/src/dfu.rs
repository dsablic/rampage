//! USB DFU update files: the 16-byte DFU suffix every `.dfu` file ends with (device, product and vendor IDs, the
//! DFU version, the `UFD` signature and a CRC-32 over the rest of the file), and the DfuSe (DFU 1.1a) image that
//! vendor tools wrap firmware in: an 11-byte `DfuSe` prefix, then per target a 274-byte `Target` header (alternate
//! setting, name, size, element count) and per element its load address and size before its bytes.

use serde::Serialize;

/// The DfuSe prefix magic.
pub const DFUSE_MAGIC: &[u8; 5] = b"DfuSe";
const PREFIX_LENGTH: usize = 11;
const TARGET_HEADER_LENGTH: usize = 274;
const ELEMENT_HEADER_LENGTH: usize = 8;
/// The DFU suffix length, and its `bLength` field.
pub const SUFFIX_LENGTH: usize = 16;
/// The most elements one image reports, over all its targets.
pub const MAX_ELEMENTS: usize = 1024;

/// The DFU suffix at the end of a `.dfu` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfuSuffix {
    /// File offset of the suffix (the file's length minus 16).
    pub offset: u64,
    pub bcd_device: u16,
    pub product_id: u16,
    pub vendor_id: u16,
    /// 0x0100 for plain DFU, 0x011a for DfuSe.
    pub bcd_dfu: u16,
    /// The stored CRC: the one's complement of the IEEE CRC-32 of every byte before it.
    pub crc: u32,
    pub crc_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfuSeElement {
    /// File offset of the element's 8-byte header.
    pub header_offset: u64,
    /// File offset of its first data byte.
    pub data_offset: u64,
    /// The address the element is written to.
    pub address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfuSeTarget {
    /// File offset of the `Target` header.
    pub offset: u64,
    /// The USB alternate setting the target is written through (0 is usually internal flash).
    pub alternate_setting: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Bytes of the target's elements, headers included.
    pub size: u32,
    pub elements: Vec<DfuSeElement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfuSeImage {
    /// File offset of the `DfuSe` prefix.
    pub offset: u64,
    pub version: u8,
    /// The image size the prefix records: prefix and targets, the suffix excluded.
    pub image_size: u32,
    pub targets: Vec<DfuSeTarget>,
    /// The DFU suffix right after the image, when one is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suffix: Option<DfuSuffix>,
    pub notes: Vec<String>,
}

impl DfuSuffix {
    /// One line naming the suffix's IDs and whether its CRC-32 holds.
    pub fn note(&self) -> String {
        format!(
            "DFU suffix: VID {:#06x}, PID {:#06x}, device {:#06x}, DFU {:#06x}, CRC-32 {:#010x} {}",
            self.vendor_id,
            self.product_id,
            self.bcd_device,
            self.bcd_dfu,
            self.crc,
            if self.crc_valid { "valid" } else { "mismatch" }
        )
    }
}

impl DfuSeImage {
    pub fn elements(&self) -> impl Iterator<Item = (&DfuSeTarget, &DfuSeElement)> {
        self.targets.iter().flat_map(|target| target.elements.iter().map(move |element| (target, element)))
    }
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The DFU suffix at `end - 16` of `bytes`, whose first byte is file offset `file_offset`: the `UFD` signature and a
/// length of 16 are required; the CRC is checked over `bytes[..end - 4]`, which must then start the file.
pub fn suffix_at(bytes: &[u8], end: usize, file_offset: u64) -> Option<DfuSuffix> {
    let start = end.checked_sub(SUFFIX_LENGTH)?;
    let suffix = bytes.get(start..end)?;
    if &suffix[8..11] != b"UFD" || suffix[11] != SUFFIX_LENGTH as u8 {
        return None;
    }
    let crc = le32(suffix, 12)?;
    let mut hasher = flate2::Crc::new();
    hasher.update(&bytes[..end - 4]);
    Some(DfuSuffix {
        offset: file_offset + start as u64,
        bcd_device: le16(suffix, 0)?,
        product_id: le16(suffix, 2)?,
        vendor_id: le16(suffix, 4)?,
        bcd_dfu: le16(suffix, 6)?,
        crc,
        crc_valid: !hasher.sum() == crc,
    })
}

/// The DfuSe image whose prefix starts `bytes` (file offset `file_offset`), or None when the prefix, a target
/// header or an element does not fit the sizes around it. Elements past [`MAX_ELEMENTS`] are counted in a note.
pub fn parse_dfuse(bytes: &[u8], file_offset: u64) -> Option<DfuSeImage> {
    if bytes.get(..5)? != DFUSE_MAGIC {
        return None;
    }
    let version = *bytes.get(5)?;
    let image_size = le32(bytes, 6)?;
    let target_count = *bytes.get(10)?;
    let image_end = usize::try_from(image_size).ok()?;
    if version != 1 || target_count == 0 || image_end < PREFIX_LENGTH + TARGET_HEADER_LENGTH {
        return None;
    }
    let mut notes = Vec::new();
    if image_end > bytes.len() {
        notes.push(format!(
            "the prefix records {image_size} bytes, {} more than the file holds from it",
            image_end - bytes.len()
        ));
    }
    let available = image_end.min(bytes.len());
    let mut targets = Vec::new();
    let mut at = PREFIX_LENGTH;
    let mut elements_read = 0usize;
    let mut elements_skipped = 0u64;
    for _ in 0..target_count {
        let header = bytes.get(at..at + TARGET_HEADER_LENGTH)?;
        if &header[..6] != b"Target" {
            return None;
        }
        let named = le32(header, 7)? != 0;
        let name = named.then(|| {
            let raw = &header[11..266];
            let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).into_owned()
        });
        let size = le32(header, 266)?;
        let count = le32(header, 270)?;
        let body = at + TARGET_HEADER_LENGTH;
        let end = body.checked_add(usize::try_from(size).ok()?)?;
        // Each element takes at least its header: a count the size cannot hold is no target header.
        if end > available || u64::from(count) * ELEMENT_HEADER_LENGTH as u64 > u64::from(size) {
            return None;
        }
        let mut elements = Vec::new();
        let mut element_at = body;
        for _ in 0..count {
            let address = le32(bytes, element_at)?;
            let element_size = le32(bytes, element_at + 4)?;
            let data = element_at + ELEMENT_HEADER_LENGTH;
            let data_end = data.checked_add(usize::try_from(element_size).ok()?)?;
            if data_end > end {
                return None;
            }
            if elements_read < MAX_ELEMENTS {
                elements.push(DfuSeElement {
                    header_offset: file_offset + element_at as u64,
                    data_offset: file_offset + data as u64,
                    address,
                    size: element_size,
                });
                elements_read += 1;
            } else {
                elements_skipped += 1;
            }
            element_at = data_end;
        }
        // Elements never run past the target (refused above), so only short of its end.
        if element_at < end {
            notes.push(format!(
                "target {} records {size} bytes, but its elements end {} bytes before that",
                targets.len(),
                end - element_at
            ));
        }
        targets.push(DfuSeTarget {
            offset: file_offset + at as u64,
            alternate_setting: header[6],
            name,
            size,
            elements,
        });
        at = end;
    }
    if elements_skipped > 0 {
        notes.push(format!("{elements_skipped} elements past the first {MAX_ELEMENTS} are not listed"));
    }
    if at != image_end && image_end <= bytes.len() {
        notes.push(format!("the targets end at {:#x}, but the prefix records {image_size:#x} bytes", at));
    }
    let suffix = (image_end <= bytes.len())
        .then(|| bytes.get(..image_end + SUFFIX_LENGTH).and_then(|image| suffix_at(image, image.len(), file_offset)))
        .flatten();
    Some(DfuSeImage { offset: file_offset, version, image_size, targets, suffix, notes })
}

/// A DfuSe file of one target named "Internal Flash" holding `elements` (load address, bytes), then a DFU suffix
/// (VID 0x1234, PID 0x5678) with its CRC: what update tools write, for fixtures.
pub fn build(elements: &[(u32, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (address, data) in elements {
        body.extend(address.to_le_bytes());
        body.extend((data.len() as u32).to_le_bytes());
        body.extend(*data);
    }
    let mut file = DFUSE_MAGIC.to_vec();
    file.push(1);
    file.extend(((PREFIX_LENGTH + TARGET_HEADER_LENGTH + body.len()) as u32).to_le_bytes());
    file.push(1);
    file.extend(b"Target\x00");
    file.extend(1u32.to_le_bytes());
    let mut name = b"Internal Flash".to_vec();
    name.resize(255, 0);
    file.extend(name);
    file.extend((body.len() as u32).to_le_bytes());
    file.extend((elements.len() as u32).to_le_bytes());
    file.extend(body);
    file.extend([0xff, 0xff, 0x78, 0x56, 0x34, 0x12, 0x1a, 0x01, b'U', b'F', b'D', SUFFIX_LENGTH as u8]);
    let mut crc = flate2::Crc::new();
    crc.update(&file);
    file.extend((!crc.sum()).to_le_bytes());
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dfuse_file_gives_its_targets_elements_and_checked_suffix() {
        let file = build(&[(0x0800_0000, &[1, 2, 3, 4]), (0x0801_0000, &[5; 16])]);
        let image = parse_dfuse(&file, 0).unwrap();
        assert_eq!(image.targets.len(), 1);
        let target = &image.targets[0];
        assert_eq!(target.name.as_deref(), Some("Internal Flash"));
        assert_eq!(target.elements.len(), 2);
        assert_eq!((target.elements[0].data_offset, target.elements[0].address), (293, 0x0800_0000));
        assert_eq!(target.elements[1].data_offset, 293 + 4 + 8);
        assert!(image.notes.is_empty(), "{:?}", image.notes);
        let suffix = image.suffix.unwrap();
        assert!(suffix.crc_valid);
        assert_eq!((suffix.vendor_id, suffix.product_id, suffix.bcd_dfu), (0x1234, 0x5678, 0x011a));
        let mut corrupt = file.clone();
        corrupt[300] ^= 1;
        assert!(!parse_dfuse(&corrupt, 0).unwrap().suffix.unwrap().crc_valid);
        // An element that runs past its target is no DfuSe image.
        let mut overrun = file.clone();
        overrun[293 - 4] = 0xff;
        assert!(parse_dfuse(&overrun, 0).is_none());
        assert!(parse_dfuse(&file[..100], 0).is_none());
    }
}
