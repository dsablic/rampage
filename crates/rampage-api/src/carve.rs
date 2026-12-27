//! Carving: finding embedded executables and containers inside any file, without opening it as a project.

use std::path::Path;
use std::time::{Duration, Instant};

use rampage_decode::DecodeOptions;
use rampage_loaders::carve::{Candidate, Carving, Confidence, Kind, Limits, MAX_CANDIDATES};
use serde::Serialize;

use crate::ApiError;
use crate::decode_codecs::ContentCodec;
use crate::decode_content::{MAX_DECODE_EXPANSION_RATIO, MAX_DECODE_INPUT_BYTES, MAX_DECODE_OUTPUT_BYTES};
use crate::layout_containers::ContainerCandidate;

/// The most candidates one page returns, so that a page fits one tool result.
pub const MAX_CARVE_PAGE: usize = 100;

/// A page of a carving: `limit` candidates from `offset`, with the scan's limitations. The scan stops one
/// candidate past the page, so there is no total: `more` says whether another page follows.
#[derive(Debug, Serialize)]
pub struct CarvingPage {
    #[serde(flatten)]
    pub carving: Carving,
    /// On the first page: see [`container_records`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container_records: Vec<ContainerCandidate>,
    pub offset: usize,
    pub more: bool,
}

/// Scans the regular file at `path` for embedded ELF, PE and Mach-O executables and common containers, reporting
/// at most `max_candidates` (at most [`MAX_CANDIDATES`]). Read-only: nothing is extracted or decompressed.
pub fn carve(path: &Path, max_candidates: Option<usize>) -> Result<Carving, ApiError> {
    let limits = Limits {
        max_candidates: max_candidates.unwrap_or(MAX_CANDIDATES).clamp(1, MAX_CANDIDATES),
        ..Limits::default()
    };
    let mut carving = rampage_loaders::carve::carve_file(path, &limits)
        .map_err(|source| ApiError::Load { path: path.to_owned(), source })?;
    let deadline = Instant::now() + UIMAGE_DECODE_DEADLINE;
    for candidate in
        carving.candidates.iter_mut().filter(|candidate| candidate.kind == Kind::UImage).take(MAX_UIMAGE_DECODES)
    {
        if let Some(note) = uimage_payload(path, candidate, deadline) {
            candidate.notes.push(note);
        }
    }
    Ok(carving)
}

/// A whole carving with its container records, as `rampage carve --json` writes it.
#[derive(Debug, Serialize)]
pub struct CarvingReport {
    #[serde(flatten)]
    pub carving: Carving,
    /// See [`container_records`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container_records: Vec<ContainerCandidate>,
}

/// [`carve`] with [`container_records`].
pub fn carve_report(path: &Path, max_candidates: Option<usize>) -> Result<CarvingReport, ApiError> {
    let mut carving = carve(path, max_candidates)?;
    let container_records = container_records(path, &mut carving);
    Ok(CarvingReport { carving, container_records })
}

/// Compressed components that a header in the file describes without any magic number: a word that is the payload's
/// length beside a byte sum or CRC-32 of the payload, or beside the size it decodes to. Only records that verify are
/// kept (a 32-bit checksum matches, or the payload decodes to exactly a stated size), and none inside a container
/// that `carving` lists with its extent, whose own header says the same. What cut the search short is added to
/// `carving`'s limitations. Reads the first [`MAX_LAYOUT_BYTES`] of the file.
///
/// [`MAX_LAYOUT_BYTES`]: crate::file_layout::MAX_LAYOUT_BYTES
pub fn container_records(path: &Path, carving: &mut Carving) -> Vec<ContainerCandidate> {
    use std::io::Read;
    let limit = crate::file_layout::MAX_LAYOUT_BYTES;
    let mut bytes = Vec::new();
    if std::fs::File::open(path).and_then(|file| file.take(limit).read_to_end(&mut bytes)).is_err() {
        return Vec::new();
    }
    let (mut records, search) = crate::file_layout::described_components(&bytes);
    let covered = |record: &ContainerCandidate| {
        let end = record.payload_offset + record.payload_length;
        carving.candidates.iter().filter(|candidate| candidate.confidence == Confidence::Validated).any(|candidate| {
            let extent = candidate.extent.unwrap_or(0);
            candidate.offset <= record.header_offset && candidate.offset.saturating_add(extent) >= end
        })
    };
    records.retain(|record| {
        let summed = record.checksum_field.is_some_and(|field| matches!(field.kind, "byte_sum32" | "crc32"));
        (summed || record.decode.is_some()) && !covered(record)
    });
    if carving.file_size > limit {
        carving.limitations.push(format!("container_records were looked for in the first {limit} bytes only"));
    }
    if search.seed_limit_reached || search.crc_budget_exhausted || search.entropy_budget_exhausted {
        carving.limitations.push(
            "the search for container_records reached a budget, so some may be missing: file_layout searches a range"
                .to_owned(),
        );
    }
    records
}

/// uImages per carve whose payload is decoded, and the time all of them may take.
const MAX_UIMAGE_DECODES: usize = 4;
const UIMAGE_DECODE_DEADLINE: Duration = Duration::from_secs(3);

/// What a validated uImage's payload is: the compression its header's byte 31 names, when it is one
/// `decode_file_range` decodes (gzip, LZMA, LZ4 or LZO, checked against the stream header it starts with where the
/// format has one), decoded once within `decode_file_range`'s budgets so that the note can give its arguments with
/// the decoded size. An uncompressed payload gets no note; another compression is only named.
fn uimage_payload(path: &Path, candidate: &Candidate, deadline: Instant) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let size = candidate.declared_size?.checked_sub(64).filter(|&size| size > 0)?;
    let offset = candidate.offset + 64;
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(candidate.offset)).ok()?;
    let mut head = Vec::new();
    file.by_ref().take(64 + 16).read_to_end(&mut head).ok()?;
    let codec = match head.get(31)? {
        0 => return None,
        1 => ContentCodec::Gzip,
        3 => ContentCodec::Lzma,
        other => {
            let name = match other {
                2 => "bzip2",
                4 => "lzo",
                5 => "lz4",
                6 => "zstd",
                _ => "an unknown",
            };
            return Some(format!(
                "the payload at {offset:#x} is {name} compressed per its header, which decode_file_range does not decode"
            ));
        }
    };
    let name = crate::decode_codecs::name(codec);
    if crate::compression_probe::framed_codec(&head[64.min(head.len())..]) != Some(codec) {
        return Some(format!("its header names {name}, but the payload at {offset:#x} starts with no {name} header"));
    }
    if size > MAX_DECODE_INPUT_BYTES as u64 {
        return Some(format!(
            "the payload at {offset:#x} is a {name} stream of {size} bytes, past decode_file_range's \
             {MAX_DECODE_INPUT_BYTES}-byte input limit"
        ));
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut stream = Vec::new();
    file.take(size).read_to_end(&mut stream).ok()?;
    let options = DecodeOptions {
        expected_output_size: 0,
        max_output_size: MAX_DECODE_OUTPUT_BYTES,
        max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
        max_steps: crate::decode_content::MAX_DECODE_STEPS,
    };
    let decoder = crate::decode_codecs::provider(codec, None, 0, 0).ok()?;
    let decoded = match decoder.decode(&stream, &options, &mut || Instant::now() >= deadline) {
        Ok(decoded) if decoded.bytes.is_empty() => {
            return Some(format!("the {name} payload at {offset:#x} decodes to nothing"));
        }
        Ok(decoded) => decoded,
        Err(rampage_decode::DecodeError::Cancelled) => {
            return Some(format!("the {name} payload at {offset:#x} was not decoded: carve's decode deadline passed"));
        }
        Err(error) => {
            return Some(format!(
                "the payload at {offset:#x} starts with a {name} header but decode_file_range would refuse it: {error}"
            ));
        }
    };
    let arguments = serde_json::json!({
        "codec": name,
        "offset": format!("{offset:#x}"),
        "length": decoded.consumed,
        "expected_output_size": decoded.bytes.len(),
    });
    Some(format!(
        "payload: {name} stream at {offset:#x} decoding to {} bytes; decode_file_range or write_decoded_range with \
         {arguments}",
        decoded.bytes.len()
    ))
}

/// [`carve`], keeping `limit` candidates (default and at most [`MAX_CARVE_PAGE`]) from `offset`. The file is
/// scanned only as far as the candidate after the page.
pub fn carve_page(path: &Path, offset: Option<usize>, limit: Option<usize>) -> Result<CarvingPage, ApiError> {
    let offset = offset.unwrap_or(0).min(MAX_CANDIDATES);
    let limit = limit.unwrap_or(MAX_CARVE_PAGE).min(MAX_CARVE_PAGE);
    let page_end = offset + limit;
    let mut carving = carve(path, Some(page_end + 1))?;
    let more = carving.candidates.len() > page_end;
    // Below MAX_CANDIDATES the cap only marks the page's end; at it, the scan's own limit is reported.
    if page_end < MAX_CANDIDATES {
        carving.treat_candidate_cap_as_page_end();
    }
    let container_records = if offset == 0 { container_records(path, &mut carving) } else { Vec::new() };
    carving.candidates = carving.candidates.into_iter().skip(offset).take(limit).collect();
    Ok(CarvingPage { carving, container_records, offset, more })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_scan_one_candidate_past_their_end() {
        let xz = [0xfd, b'7', b'z', b'X', b'Z', 0, 0, 4, 0xe6, 0xd6, 0xb4, 0x46];
        let path = std::env::temp_dir().join(format!("rampage-carve-page-{}", std::process::id()));
        std::fs::write(&path, xz.repeat(10)).unwrap();
        let page = carve_page(&path, Some(2), Some(3));
        let last = carve_page(&path, Some(8), Some(5));
        let past = carve_page(&path, Some(20), None);
        std::fs::remove_file(&path).unwrap();

        let page = page.unwrap();
        let offsets: Vec<u64> = page.carving.candidates.iter().map(|candidate| candidate.offset).collect();
        assert_eq!((offsets, page.offset, page.more), (vec![24, 36, 48], 2, true));
        assert!(!page.carving.truncated, "{:?}", page.carving.limitations);
        assert!(!page.carving.limitations.iter().any(|text| text.contains("candidate cap")));
        let last = last.unwrap();
        assert_eq!((last.carving.candidates.len(), last.more, last.carving.truncated), (2, false, false));
        let past = past.unwrap();
        assert_eq!((past.carving.candidates.len(), past.more), (0, false));
    }

    /// A uImage around `payload` (compression type `kind`), after `skip` bytes of a vendor header.
    fn uimage(payload: &[u8], kind: u8, skip: usize) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        header[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        header[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        header[16..20].copy_from_slice(&0x8006_0000u32.to_be_bytes());
        header[29] = 5;
        header[31] = kind;
        header[32..38].copy_from_slice(b"kernel");
        let mut crc = flate2::Crc::new();
        crc.update(&header);
        header[4..8].copy_from_slice(&crc.sum().to_be_bytes());
        let mut file = vec![0u8; skip];
        file.extend(header);
        file.extend(payload);
        file.extend([0xff; 32]);
        file
    }

    /// A record that names a stream's length, sum and decoded size is listed with the arguments that decode it, on the
    /// first page only; the same record inside a listed container, or with a wrong sum and size, is not.
    #[test]
    fn a_verified_container_record_gets_decode_arguments() {
        let original = rampage_decode::encode::synthetic_firmware(20_000, 5);
        let stream = rampage_decode::encode::lzss(&rampage_decode::Lzss::classic_4k(4078, 0), &original);
        let sum = stream.iter().fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)));
        let container = |sum: u32, size: u32| {
            let mut file = vec![0x5a; 0x28];
            for value in [0x6000_0000, 0x40, stream.len() as u32, sum, 0x6000_0000, size] {
                file.extend(value.to_le_bytes());
            }
            file.extend(&stream);
            file.resize(file.len().next_multiple_of(4) + 64, 0xff);
            file
        };
        let path = std::env::temp_dir().join(format!("rampage-carve-record-{}", std::process::id()));
        let page = |file: &[u8], offset| {
            std::fs::write(&path, file).unwrap();
            carve_page(&path, Some(offset), None).unwrap()
        };
        let size = original.len() as u32;
        let found = page(&container(sum, size), 0).container_records;
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].payload_offset, found[0].payload_length), (0x40, stream.len() as u64));
        let arguments = found[0].decode.as_ref().unwrap();
        assert_eq!((arguments.codec, arguments.expected_output_size), (ContentCodec::Lzss4k, original.len()));
        assert!(page(&container(sum, size), 1).container_records.is_empty());

        // The sizes alone prove the stream; the sum alone does too, but gives no decode arguments.
        let unsummed = page(&container(sum ^ 0x55, size), 0).container_records;
        assert!(unsummed[0].checksum_field.is_none_or(|field| field.kind == "byte_sum16"));
        assert!(unsummed[0].decode.is_some());
        let unsized_ = page(&container(sum, size + 1), 0).container_records;
        assert_eq!(unsized_[0].checksum_field.unwrap().kind, "byte_sum32");
        assert!(unsized_[0].decode.is_none());
        assert!(page(&container(sum ^ 0x5555_5555, size + 1), 0).container_records.is_empty());

        // A uImage's own header words say what its entry says already.
        let inside = page(&uimage(&container(sum, size), 0, 16), 0);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(inside.carving.candidates[0].kind, Kind::UImage);
        assert!(inside.container_records.is_empty(), "{:?}", inside.container_records);
    }

    /// Field gap: a uImage's LZMA kernel was described by carve but decoded with a script.
    #[test]
    fn a_uimage_payload_gets_decode_arguments() {
        use std::io::Write;
        let kernel = rampage_decode::encode::synthetic_firmware(150_000, 3);
        let options = lzma_rust2::LzmaOptions::with_preset(6);
        let mut writer =
            lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, Some(kernel.len() as u64)).unwrap();
        writer.write_all(&kernel).unwrap();
        let lzma = writer.finish().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&kernel).unwrap();
        let gzip = gzip.finish().unwrap();
        for (kind, payload, codec) in [(3, lzma, "lzma"), (1, gzip, "gzip")] {
            let path = std::env::temp_dir().join(format!("rampage-carve-uimage-{codec}-{}", std::process::id()));
            std::fs::write(&path, uimage(&payload, kind, 8763)).unwrap();
            let carving = carve(&path, None);
            std::fs::remove_file(&path).unwrap();
            let carving = carving.unwrap();
            let image = carving.candidates.iter().find(|candidate| candidate.kind == Kind::UImage).unwrap();
            let note = image.notes.iter().find(|note| note.starts_with("payload:")).expect("a payload note");
            let expected = serde_json::json!({
                "codec": codec,
                "offset": format!("{:#x}", 8763 + 64),
                "length": payload.len(),
                "expected_output_size": kernel.len(),
            });
            assert!(note.ends_with(&expected.to_string()), "{note}");
        }
        // Review: the payload codec comes from header byte 31, not from sniffing the payload. One the header calls
        // uncompressed gets no note; zstd is named, not decoded.
        for (kind, note) in [(0, None), (6, Some("zstd compressed per its header"))] {
            let path = std::env::temp_dir().join(format!("rampage-carve-uimage-type{kind}-{}", std::process::id()));
            std::fs::write(&path, uimage(&kernel, kind, 8763)).unwrap();
            let carving = carve(&path, None);
            std::fs::remove_file(&path).unwrap();
            let carving = carving.unwrap();
            let image = carving.candidates.iter().find(|candidate| candidate.kind == Kind::UImage).unwrap();
            let found = image.notes.iter().find(|text| text.contains("payload"));
            match note {
                None => assert_eq!(found, None),
                Some(note) => assert!(found.is_some_and(|found| found.contains(note)), "{:?}", image.notes),
            }
        }
    }
}
