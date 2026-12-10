//! NXP i.MX boot images (i.MX 5/6/7 and i.MX 8M): the Image Vector Table (IVT) the boot ROM reads, the boot data
//! it points at (where the image loads and how long it is), the Device Configuration Data (DCD) the ROM runs before
//! loading, and the High Assurance Boot (HAB) Command Sequence File (CSF) pointer, which is zero in an unsigned
//! image. Addresses map to the file by the IVT's own address: file offset = IVT offset + (address - IVT address).

use serde::Serialize;

pub const IVT_TAG: u8 = 0xd1;
const DCD_TAG: u8 = 0xd2;
const CSF_TAG: u8 = 0xd4;
const IVT_LENGTH: usize = 0x20;
/// The most DCD commands read; the ROM's own DCD limit is 1768 bytes.
const MAX_DCD_BYTES: usize = 1768;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImxBootImage {
    /// File offset of the IVT. A `u-boot.imx` file starts with it; on SD/eMMC and SPI NOR it sits at 0x400.
    pub ivt_offset: u64,
    /// IVT version byte: 0x40 on i.MX 6/7, 0x41 to 0x43 on i.MX 7 and 8M.
    pub version: u8,
    /// The address the ROM jumps to after loading.
    pub entry: u32,
    /// The IVT's own address once loaded (`self`).
    pub ivt_address: u32,
    pub boot_data: Option<BootData>,
    pub dcd: Option<Dcd>,
    /// The HAB CSF address; zero means the image is not signed.
    pub csf_address: u32,
    /// Whether a CSF header (tag 0xd4) is at the CSF address in the file.
    pub csf_present: bool,
    /// File offset of the entry, when it falls inside the file.
    pub entry_offset: Option<u64>,
    pub notes: Vec<String>,
    /// Whether a FlexSPI configuration block (`FCFB`) sits 0x1000 or 0xc00 before the IVT, as on i.MX RT.
    #[serde(skip)]
    pub fcfb: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootData {
    /// The image's load address: usually 0x400 before the IVT, where the boot device's image starts.
    pub start: u32,
    /// The image's length from `start`, CSF space included.
    pub length: u32,
    /// Whether the image is a ROM plugin that returns to the ROM rather than a final image.
    pub plugin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dcd {
    pub address: u32,
    pub length: u16,
    /// Commands by kind: write data, check data, NOP, unlock.
    pub writes: usize,
    pub checks: usize,
    pub other: usize,
    /// Distinct register addresses the write commands set, as the ROM configures clocks and DDR with them.
    pub write_targets: usize,
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

impl ImxBootImage {
    /// The file offset of `address`, if it is at or after the IVT's address and inside `file_length`.
    pub fn file_offset(&self, address: u32, file_length: u64) -> Option<u64> {
        let offset = self.ivt_offset.checked_add(u64::from(address.checked_sub(self.ivt_address)?))?;
        (offset < file_length).then_some(offset)
    }

    /// Whether this is an i.MX RT (Cortex-M7) image: a Thumb entry, and the IVT where that boot ROM reads it from
    /// FlexSPI NOR (0x1000) or behind a FlexSPI configuration block. i.MX 6/7/8M entries are A32 or AArch64, and
    /// their IVTs sit at 0 or 0x400.
    pub fn cortex_m(&self) -> bool {
        self.entry & 1 == 1 && (self.ivt_offset == 0x1000 || self.fcfb)
    }

    /// Bytes from the IVT to the image's end (boot data start plus length), or None without boot data.
    pub fn length_from_ivt(&self) -> Option<u64> {
        let data = self.boot_data.as_ref()?;
        let end = u64::from(data.start) + u64::from(data.length);
        end.checked_sub(u64::from(self.ivt_address))
    }
}

/// The i.MX boot image whose IVT starts at `offset` in `bytes`, or None when the IVT header or its pointers do not
/// hold together. Pointers outside the file are reported, not followed.
pub fn parse(bytes: &[u8], offset: usize) -> Option<ImxBootImage> {
    let ivt = bytes.get(offset..offset + IVT_LENGTH)?;
    if ivt[0] != IVT_TAG || be16(ivt, 1)? != IVT_LENGTH as u16 || !(0x40..=0x43).contains(&ivt[3]) {
        return None;
    }
    let [entry, reserved1, dcd_address, boot_data_address, ivt_address, csf_address, reserved2] =
        [4, 8, 12, 16, 20, 24, 28].map(|at| le32(ivt, at).unwrap_or(u32::MAX));
    // The ROM requires the reserved words zero; a nonzero IVT address and an entry are always present.
    if reserved1 != 0 || reserved2 != 0 || ivt_address == 0 || entry == 0 || ivt_address % 4 != 0 {
        return None;
    }
    let mut image = ImxBootImage {
        ivt_offset: offset as u64,
        version: ivt[3],
        entry,
        ivt_address,
        boot_data: None,
        dcd: None,
        csf_address,
        csf_present: false,
        entry_offset: None,
        notes: Vec::new(),
        fcfb: [0x1000, 0xc00]
            .into_iter()
            .any(|before| offset.checked_sub(before).and_then(|at| bytes.get(at..at + 4)) == Some(b"FCFB".as_slice())),
    };
    let file_length = bytes.len() as u64;
    let at = |address: u32| {
        let relative = usize::try_from(address.checked_sub(ivt_address)?).ok()?;
        offset.checked_add(relative).filter(|&at| at < bytes.len())
    };
    // Image tools put the boot data just after the IVT; anything else makes the header a coincidence.
    if boot_data_address != ivt_address.checked_add(IVT_LENGTH as u32)? {
        return None;
    }
    let boot_data = at(boot_data_address)?;
    let (start, length, plugin) = (le32(bytes, boot_data)?, le32(bytes, boot_data + 4)?, le32(bytes, boot_data + 8)?);
    if plugin > 1 || start > ivt_address || length == 0 {
        return None;
    }
    image.boot_data = Some(BootData { start, length, plugin: plugin == 1 });
    if dcd_address != 0 {
        match at(dcd_address).and_then(|offset| dcd(bytes, offset, dcd_address)) {
            Some(dcd) => image.dcd = Some(dcd),
            None => image.notes.push(format!("the DCD pointer {dcd_address:#x} does not lead to a DCD header")),
        }
    }
    if csf_address != 0 {
        image.csf_present = at(csf_address).is_some_and(|offset| bytes.get(offset) == Some(&CSF_TAG));
        if !image.csf_present {
            image.notes.push(format!(
                "the CSF pointer {csf_address:#x} is set but no CSF header (tag 0xd4) is there in the file"
            ));
        }
    }
    image.entry_offset = image.file_offset(entry, file_length);
    if image.entry_offset.is_none() {
        image.notes.push(format!("the entry {entry:#x} is outside the file's bytes from the IVT"));
    }
    Some(image)
}

fn dcd(bytes: &[u8], offset: usize, address: u32) -> Option<Dcd> {
    if *bytes.get(offset)? != DCD_TAG || !(0x40..=0x43).contains(bytes.get(offset + 3)?) {
        return None;
    }
    let length = be16(bytes, offset + 1)?;
    let end = offset + usize::from(length).min(MAX_DCD_BYTES);
    let mut dcd = Dcd { address, length, writes: 0, checks: 0, other: 0, write_targets: 0 };
    let mut targets = std::collections::BTreeSet::new();
    let mut at = offset + 4;
    while at + 4 <= end.min(bytes.len()) {
        let command_length = usize::from(be16(bytes, at + 1)?);
        if command_length < 4 {
            break;
        }
        match bytes[at] {
            0xcc => {
                dcd.writes += 1;
                // Address/value pairs follow the four-byte command header.
                let mut pair = at + 4;
                while pair + 8 <= (at + command_length).min(end) {
                    targets.insert(be32(bytes, pair)?);
                    pair += 8;
                }
            }
            0xcf => dcd.checks += 1,
            _ => dcd.other += 1,
        }
        at += command_length;
    }
    dcd.write_targets = targets.len();
    Some(dcd)
}

/// The IVTs in `bytes` on 1 KiB boundaries of the file, where boot images are stored (the start of a `u-boot.imx`
/// file, 0x400 in an SD, eMMC or SPI NOR dump), at most `limit`. `bytes` start at `file_offset` in the file.
pub fn scan(bytes: &[u8], file_offset: u64, limit: usize) -> Vec<ImxBootImage> {
    let mut found = Vec::new();
    let mut offset = usize::try_from(file_offset.next_multiple_of(0x400) - file_offset).unwrap_or(usize::MAX);
    while offset.saturating_add(IVT_LENGTH) <= bytes.len() && found.len() < limit {
        if let Some(image) = parse(bytes, offset) {
            let skip = image.length_from_ivt().unwrap_or(0x1000).max(0x400);
            found.push(image);
            let next = (file_offset + offset as u64).saturating_add(skip).next_multiple_of(0x400);
            offset = usize::try_from(next - file_offset).unwrap_or(usize::MAX);
            continue;
        }
        offset = offset.saturating_add(0x400);
    }
    found
}
