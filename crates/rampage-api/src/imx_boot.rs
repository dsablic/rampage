//! i.MX boot images (see [`rampage_loaders::imx`]) as `file_layout` evidence, `binary_info` guidance and a `raw`
//! selector that opens the image at its load address with its entry.

use rampage_loaders::imx::ImxBootImage;
use serde_json::{Value, json};

/// Images a `file_layout` range reports at most.
pub(crate) const MAX_IMX_HINTS: usize = 4;

/// The `raw` selector for the image's code: A32 from the IVT's file offset, based at the IVT's address, with the
/// ROM's entry. `file_length` counts the bytes from the start of the file (or range) the offsets are in.
pub(crate) fn selector(image: &ImxBootImage, file_length: u64) -> Value {
    selector_at(image, file_length, 0)
}

/// [`selector`] with `base` added to its file offset.
fn selector_at(image: &ImxBootImage, file_length: u64, base: u64) -> Value {
    if image.cortex_m() {
        return cortex_m_selector(image, file_length, base);
    }
    let available = file_length.saturating_sub(image.ivt_offset);
    let length =
        image.length_from_ivt().unwrap_or(available).min(available).min(rampage_loaders::MAX_RAW_NATIVE_BYTES as u64);
    json!({
        "profile": "arm",
        "offset": format!("{:#x}", image.ivt_offset + base),
        "length": length,
        "base_address": format!("{:#x}", image.ivt_address),
        "entry": format!("{:#x}", image.entry),
    })
}

/// The `raw` selector for an i.MX RT image: Cortex-M from the image's start (the boot data start, where the FlexSPI
/// configuration block lies), at that address, with `vector_table: true`, which finds the table behind the boot
/// header. When the file does not hold the image's start, from the file's start at the address it maps to.
fn cortex_m_selector(image: &ImxBootImage, file_length: u64, base: u64) -> Value {
    let ivt_address = u64::from(image.ivt_address);
    let start = image
        .boot_data
        .as_ref()
        .map(|data| u64::from(data.start))
        .filter(|&start| ivt_address - start <= image.ivt_offset)
        .unwrap_or(ivt_address.saturating_sub(image.ivt_offset));
    let offset = image.ivt_offset.saturating_sub(ivt_address - start);
    let available = file_length.saturating_sub(offset);
    let length = image
        .boot_data
        .as_ref()
        .map_or(available, |data| u64::from(data.length))
        .min(available)
        .min(rampage_loaders::MAX_RAW_NATIVE_BYTES as u64);
    json!({
        "profile": "cortex-m",
        "offset": format!("{:#x}", offset + base),
        "length": length,
        "base_address": format!("{start:#x}"),
        "vector_table": true,
    })
}

/// One line per fact. `base` is added to the image's offsets, which are relative to the bytes it was parsed from.
pub(crate) fn evidence(image: &ImxBootImage, file_length: u64, base: u64) -> Vec<String> {
    let mut lines = vec![format!(
        "{} v{:#x}: entry {:#x}, IVT loaded at {:#x}{}",
        if image.cortex_m() { "i.MX RT boot header (Cortex-M7, Thumb entry): IVT" } else { "i.MX IVT" },
        image.version,
        image.entry,
        image.ivt_address,
        image.boot_data.as_ref().map_or_else(String::new, |data| format!(
            ", image {:#x}..{:#x} ({} bytes){}",
            data.start,
            u64::from(data.start) + u64::from(data.length),
            data.length,
            if data.plugin { ", a ROM plugin" } else { "" }
        ))
    )];
    if let Some(dcd) = &image.dcd {
        lines.push(format!(
            "DCD at {:#x}: {} write, {} check and {} other commands; the writes set {} registers (clock and DDR setup)",
            dcd.address, dcd.writes, dcd.checks, dcd.other, dcd.write_targets
        ));
    }
    lines.push(match (image.csf_address, image.csf_present) {
        (0, _) => "HAB: unsigned (the CSF pointer is 0), so the ROM does not authenticate this image".to_owned(),
        (address, true) => format!("HAB: signed, CSF at {address:#x}"),
        (address, false) => format!("HAB: CSF pointer {address:#x}, but no CSF header is in the file"),
    });
    let raw = selector_at(image, file_length, base);
    if image.version >= 0x41 && !image.cortex_m() {
        lines.push(
            "IVT versions 0x41 and up are also i.MX 8M, whose boot code is AArch64: if so, the A32 selector below \
             does not apply; read it with inspect_raw_code (arch aarch64)"
                .to_owned(),
        );
    }
    lines.push(format!("open the code with \"raw\":{raw}"));
    lines.extend(image.notes.iter().cloned());
    lines
}

/// Guidance for a file that is `image`, `file_length` bytes long.
pub(crate) fn guidance_for(image: &ImxBootImage, file_length: u64) -> String {
    format!(
        "The file is an NXP i.MX boot image (U-Boot or another first-stage image), not an executable with a header \
         the loaders open: {}. Raw-capable tools (binary_info, list_functions, decompile, lock_mechanisms, ...) \
         take that selector.",
        evidence(image, file_length, 0).join("; ")
    )
}

/// Guidance for bytes that start with (or hold at 0x400) an i.MX boot image.
#[cfg(test)]
fn guidance(bytes: &[u8]) -> Option<String> {
    let image = [0, 0x400].into_iter().find_map(|offset| rampage_loaders::imx::parse(bytes, offset))?;
    Some(guidance_for(&image, bytes.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A u-boot.imx-shaped file: IVT at 0 for an image loaded at 0x877ff000 (IVT at 0x877ff400), boot data, a DCD
    /// with two writes, then A32 code at the entry.
    fn uboot_imx(csf: u32) -> Vec<u8> {
        let ivt_address = 0x877f_f400u32;
        let mut file = vec![0xd1, 0x00, 0x20, 0x40];
        for word in [0x8780_0000u32, 0, ivt_address + 0x2c, ivt_address + 0x20, ivt_address, csf, 0] {
            file.extend(word.to_le_bytes());
        }
        for word in [0x877f_f000u32, 0x0001_0000, 0] {
            file.extend(word.to_le_bytes());
        }
        file.extend([0xd2, 0x00, 0x18, 0x41, 0xcc, 0x00, 0x14, 0x04]);
        for word in [0x020c_4068u32, 0xffff_ffff, 0x021b_0000, 0x8318_0000] {
            file.extend(word.to_be_bytes());
        }
        file.resize(0xc00, 0);
        file.extend([0xe92d_4010u32, 0xe12f_ff1e].iter().flat_map(|word| word.to_le_bytes()));
        file.resize(0x2000, 0);
        file
    }

    #[test]
    fn an_unsigned_image_gives_its_facts_and_a_raw_selector() {
        let file = uboot_imx(0);
        let image = rampage_loaders::imx::parse(&file, 0).unwrap();
        assert_eq!(image.entry_offset, Some(0xc00));
        let dcd = image.dcd.as_ref().unwrap();
        assert_eq!((dcd.writes, dcd.write_targets), (1, 2));
        let lines = evidence(&image, file.len() as u64, 0);
        assert!(lines.iter().any(|line| line.contains("HAB: unsigned")), "{lines:?}");
        let raw = selector(&image, file.len() as u64);
        assert_eq!(raw["base_address"], "0x877ff400");
        assert_eq!(raw["entry"], "0x87800000");
        assert_eq!(raw["length"], 0x2000);
        assert!(guidance(&file).unwrap().contains("\"profile\":\"arm\""));
        let mut dump = vec![0u8; 0x400];
        dump.extend(&file);
        assert!(guidance(&dump).unwrap().contains("\"offset\":\"0x400\""));
    }

    #[test]
    fn a_signed_image_names_its_csf_and_noise_is_refused() {
        let mut file = uboot_imx(0x8780_0f00);
        file[0x1b00] = 0xd4;
        let image = rampage_loaders::imx::parse(&file, 0).unwrap();
        assert!(image.csf_present);
        assert!(evidence(&image, file.len() as u64, 0).iter().any(|line| line.contains("HAB: signed")));
        let mut reserved = uboot_imx(0);
        reserved[8] = 1;
        assert!(rampage_loaders::imx::parse(&reserved, 0).is_none());
        let mut pointer = uboot_imx(0);
        pointer[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        assert!(rampage_loaders::imx::parse(&pointer, 0).is_none());
    }
}
