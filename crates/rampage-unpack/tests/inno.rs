//! Inno Setup 6.x installers built in memory: a minimal PE whose resources hold the loader's offset table, the setup
//! header blocks (the 6.3 layout, or 6.4's with SHA-256 hashes), and data chunks in LZMA2, LZMA, zlib or stored form.

use rampage_unpack::{
    At, EntryKind, Format, Limits, UnpackError, encode_call_instructions, extract, list, read_entries, with_image,
};
use sha1::Digest;

use crate::support::Scratch;

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn wide(out: &mut Vec<u8>, text: &str) {
    let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    u32le(out, units.len() as u32);
    out.extend_from_slice(&units);
}

fn bytes(out: &mut Vec<u8>, data: &[u8]) {
    u32le(out, data.len() as u32);
    out.extend_from_slice(data);
}

/// A file of the installer: its destination and content, whether it is stored with the call filter, and the chunk
/// it lies in.
struct File {
    destination: &'static str,
    content: Vec<u8>,
    call_filter: bool,
    chunk: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Packing {
    Lzma2,
    Lzma,
    Zlib,
    Stored,
}

struct Installer {
    banner: &'static str,
    packing: Packing,
    files: Vec<File>,
    /// Further `[Files]` entries installing the data of file `.1` to `.0`.
    shared: Vec<(String, usize)>,
    encrypted: bool,
    /// The 6.4 layout: a longer encryption record, the exclusion filter string, SHA-256 hashes.
    six_four: bool,
    revision: u32,
    /// Bytes of the setup records XORed with a value before compressing (the block CRCs stay right).
    mangle: Option<(usize, u8)>,
}

fn lzma(data: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::LzmaOptions::with_preset(6);
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
    std::io::Write::write_all(&mut writer, data).unwrap();
    let props = writer.props();
    let mut out = vec![props];
    out.extend_from_slice(&options.dict_size.to_le_bytes());
    out.extend(writer.finish().unwrap());
    out
}

fn lzma2(data: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::Lzma2Options::with_preset(6);
    let dict = options.lzma_options.dict_size;
    let property = (0u8..40).find(|bits| (2u32 | u32::from(bits & 1)) << (u32::from(*bits) / 2 + 11) >= dict).unwrap();
    let mut writer = lzma_rust2::Lzma2Writer::new(Vec::new(), options);
    std::io::Write::write_all(&mut writer, data).unwrap();
    let mut out = vec![property];
    out.extend(writer.finish().unwrap());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, data).unwrap();
    encoder.finish().unwrap()
}

/// A header block: CRC-checked size and flag, then 4 KiB chunks each after its CRC-32.
fn block(records: &[u8]) -> Vec<u8> {
    let packed = lzma(records);
    let mut stored = Vec::new();
    for chunk in packed.chunks(4096) {
        u32le(&mut stored, crc32fast::hash(chunk));
        stored.extend_from_slice(chunk);
    }
    let mut head = Vec::new();
    u32le(&mut head, stored.len() as u32);
    head.push(1);
    let mut out = Vec::new();
    u32le(&mut out, crc32fast::hash(&head));
    out.extend_from_slice(&head);
    out.extend_from_slice(&stored);
    out
}

/// The offset of the loader table in every built installer.
const TABLE_AT: usize = 0x258;

/// A PE32 with one `.rsrc` section holding `RT_RCDATA`/11111/1033 = `table`, padded to 0x400 bytes.
fn loader(table: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    let mut header = Vec::new();
    header.extend_from_slice(b"PE\0\0");
    u16le(&mut header, 0x14c);
    u16le(&mut header, 1);
    header.extend_from_slice(&[0; 12]);
    u16le(&mut header, 224);
    u16le(&mut header, 0x0102);
    let mut optional = vec![0u8; 224];
    optional[..2].copy_from_slice(&0x10bu16.to_le_bytes());
    optional[92..96].copy_from_slice(&16u32.to_le_bytes());
    optional[112..116].copy_from_slice(&0x1000u32.to_le_bytes());
    optional[116..120].copy_from_slice(&0x200u32.to_le_bytes());
    header.extend_from_slice(&optional);
    let mut section = b".rsrc\0\0\0".to_vec();
    for value in [0x200u32, 0x1000, 0x200, 0x200, 0, 0, 0, 0x4000_0040] {
        u32le(&mut section, value);
    }
    section.truncate(40);
    header.extend_from_slice(&section);
    pe[0x40..0x40 + header.len()].copy_from_slice(&header);
    let mut resources = Vec::new();
    for (id, target) in [(10u32, 0x8000_0018u32), (11111, 0x8000_0030), (1033, 0x48)] {
        resources.extend_from_slice(&[0; 12]);
        u16le(&mut resources, 0);
        u16le(&mut resources, 1);
        u32le(&mut resources, id);
        u32le(&mut resources, target);
    }
    u32le(&mut resources, 0x1000 + TABLE_AT as u32 - 0x200);
    u32le(&mut resources, table.len() as u32);
    u64le(&mut resources, 0);
    resources.extend_from_slice(table);
    pe[0x200..0x200 + resources.len()].copy_from_slice(&resources);
    pe
}

impl Installer {
    fn new(packing: Packing, files: Vec<File>) -> Self {
        Self {
            banner: "Inno Setup Setup Data (6.3.0)",
            packing,
            files,
            shared: Vec::new(),
            encrypted: false,
            six_four: false,
            revision: 1,
            mangle: None,
        }
    }

    /// The setup records (first header block, uncompressed) and the data entries (second) for `locations`.
    fn records(&self, locations: &[(u32, u64, u64)]) -> (Vec<u8>, Vec<u8>) {
        let mut setup = Vec::new();
        wide(&mut setup, "Demo App");
        for _ in 0..8 {
            wide(&mut setup, "");
        }
        wide(&mut setup, "1.0");
        for _ in 0..20 {
            wide(&mut setup, "");
        }
        wide(&mut setup, "");
        wide(&mut setup, "x64compatible");
        if self.six_four {
            wide(&mut setup, "");
        }
        for text in [&b"license"[..], b"", b"", b"IFPS"] {
            bytes(&mut setup, text);
        }
        // Languages, messages, permissions, types, components, tasks, directories, files, data entries, icons...
        let mut counts = [0u32; 16];
        counts[0] = 1;
        counts[7] = (self.files.len() + self.shared.len() + 1) as u32;
        counts[8] = self.files.len() as u32;
        counts[9] = 1;
        for count in counts {
            u32le(&mut setup, count);
        }
        let password = if self.six_four { 48 } else { 28 };
        setup.extend(vec![0; 20 + 4 + 4 + 1 + 4 + 4 + 1 + password + 8 + 4 + 6]);
        setup.push(match self.packing {
            Packing::Lzma2 => 4,
            Packing::Lzma => 3,
            Packing::Zlib => 1,
            Packing::Stored => 0,
        });
        setup.extend_from_slice(&[0; 2 + 8 + 7]);
        for text in ["default", "English", "Tahoma", "Arial", "Verdana", "Arial"] {
            wide(&mut setup, text);
        }
        for text in [&b"messages"[..], b"", b"", b""] {
            bytes(&mut setup, text);
        }
        setup.extend_from_slice(&[0; 21]);
        let file_entry = |setup: &mut Vec<u8>, destination: &str, location: u32, kind: u8| {
            wide(setup, "");
            wide(setup, destination);
            for text in ["", "", "main", "", "", "IsWin64", "", ""] {
                wide(setup, text);
            }
            setup.extend_from_slice(&[0; 20]);
            u32le(setup, location);
            setup.extend_from_slice(&[0; 4 + 8]);
            u16le(setup, 0xffff);
            setup.extend_from_slice(&[0; 4]);
            setup.push(kind);
        };
        file_entry(&mut setup, "", u32::MAX, 1);
        for (index, file) in self.files.iter().enumerate() {
            file_entry(&mut setup, file.destination, index as u32, 0);
        }
        for (destination, index) in &self.shared {
            file_entry(&mut setup, destination, *index as u32, 0);
        }
        // An icon entry opens with its name.
        wide(&mut setup, "{group}\\Demo");
        if let Some((at, value)) = self.mangle {
            setup[at] ^= value;
        }

        let mut entries = Vec::new();
        for (file, (chunk_offset, offset, chunk_size)) in self.files.iter().zip(locations) {
            u32le(&mut entries, 0);
            u32le(&mut entries, 0);
            u32le(&mut entries, *chunk_offset);
            u64le(&mut entries, *offset);
            u64le(&mut entries, file.content.len() as u64);
            u64le(&mut entries, *chunk_size);
            if self.six_four {
                entries.extend_from_slice(&sha2::Sha256::digest(&file.content));
            } else {
                entries.extend_from_slice(&sha1::Sha1::digest(&file.content));
            }
            entries.extend_from_slice(&[0; 16]);
            let mut flags = 0u16;
            if file.call_filter {
                flags |= 1 << 4;
            }
            if self.encrypted {
                flags |= 1 << 6;
            }
            if self.packing != Packing::Stored {
                flags |= 1 << 7;
            }
            u16le(&mut entries, flags);
            entries.push(0);
        }
        (setup, entries)
    }

    fn build(&self) -> Vec<u8> {
        // The data: each chunk is the concatenation of its files, compressed. Files are listed chunk by chunk.
        let chunks = self.files.iter().map(|file| file.chunk).max().map_or(0, |last| last + 1);
        let mut data = Vec::new();
        let mut locations = Vec::new();
        for chunk in 0..chunks {
            let mut plain = Vec::new();
            let mut offsets = Vec::new();
            for file in self.files.iter().filter(|file| file.chunk == chunk) {
                offsets.push(plain.len() as u64);
                if file.call_filter {
                    plain.extend(encode_call_instructions(&file.content));
                } else {
                    plain.extend_from_slice(&file.content);
                }
            }
            let packed = match self.packing {
                Packing::Lzma2 => lzma2(&plain),
                Packing::Lzma => lzma(&plain),
                Packing::Zlib => zlib(&plain),
                Packing::Stored => plain.clone(),
            };
            let chunk_offset = data.len() as u32;
            data.extend_from_slice(b"zlb\x1a");
            data.extend_from_slice(&packed);
            locations.extend(offsets.into_iter().map(|offset| (chunk_offset, offset, packed.len() as u64)));
        }
        let (setup, entries) = self.records(&locations);

        let data_offset = 0x400u32;
        let header_offset = data_offset + data.len() as u32;
        let mut header = self.banner.as_bytes().to_vec();
        header.resize(64, 0);
        header.extend(block(&setup));
        header.extend(block(&entries));
        let total = header_offset + header.len() as u32;
        let mut table = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a".to_vec();
        for value in [self.revision, total, 0, 0, 0, header_offset, data_offset] {
            u32le(&mut table, value);
        }
        let crc = crc32fast::hash(&table);
        u32le(&mut table, crc);
        let mut out = loader(&table);
        out.extend_from_slice(&data);
        out.extend_from_slice(&header);
        out
    }
}

/// x86-like code with calls and jumps across more than one 64 KiB filter block.
fn code(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut code: Vec<u8> = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    code[..2].copy_from_slice(b"MZ");
    for at in (64..code.len() - 5).step_by(29) {
        let target = ((at as i32 * 7) % 4000 - 2000).to_le_bytes();
        code[at] = if at % 2 == 0 { 0xe8 } else { 0xe9 };
        code[at + 1..at + 5].copy_from_slice(&target);
    }
    code
}

fn files() -> Vec<File> {
    vec![
        File { destination: "{app}\\bin\\tool.dll", content: code(0x9e37_79b9, 150_000), call_filter: true, chunk: 0 },
        File { destination: "{app}\\readme.txt", content: b"read me\r\n".repeat(50), call_filter: false, chunk: 0 },
        File {
            destination: "{commonappdata}\\Demo\\config.ini",
            content: b"[a]\nb=1\n".to_vec(),
            call_filter: false,
            chunk: 1,
        },
        File { destination: "{app}\\README.TXT", content: b"another copy".to_vec(), call_filter: false, chunk: 1 },
        // A filtered executable at a non-zero offset in its chunk: the filter counts from the file's start.
        File { destination: "{app}\\helper.exe", content: code(0x1234_5678, 70_000), call_filter: true, chunk: 1 },
    ]
}

fn write(scratch: &Scratch, installer: &Installer) -> std::path::PathBuf {
    let path = scratch.join("setup.exe");
    std::fs::write(&path, installer.build()).unwrap();
    path
}

#[test]
fn an_installer_lists_its_files_by_destination() {
    let scratch = Scratch::new("inno-list");
    let path = write(&scratch, &Installer::new(Packing::Lzma2, files()));
    assert_eq!(rampage_unpack::sniff(&path), Some(Format::InnoSetup));
    let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
    assert_eq!(listing.layers[0].format, Format::InnoSetup);
    let notes = listing.layers[0].notes.join("\n");
    assert!(notes.contains("Inno Setup 6.3.0 setup data: `Demo App` 1.0"), "{notes}");
    assert!(notes.contains("5 files in 2 lzma2 chunks"), "{notes}");
    assert!(notes.contains("2 executables stored with the call-instruction filter"), "{notes}");
    let entries: Vec<(&str, EntryKind, u64)> =
        listing.entries.iter().map(|entry| (entry.path.as_str(), entry.kind, entry.size)).collect();
    assert_eq!(
        entries,
        [
            ("{app}/bin/tool.dll", EntryKind::File, 150_000),
            ("{app}/readme.txt", EntryKind::File, 450),
            ("{commonappdata}/Demo/config.ini", EntryKind::File, 8),
            ("{app}/README~2.TXT", EntryKind::File, 12),
            ("{app}/helper.exe", EntryKind::File, 70_000),
        ]
    );
    assert_eq!(listing.entries[0].note.as_deref(), Some("components: main; check: IsWin64"));
}

#[test]
fn numbered_names_never_collide_with_real_destinations() {
    let scratch = Scratch::new("inno-names");
    let file =
        |destination, content: &[u8]| File { destination, content: content.to_vec(), call_filter: false, chunk: 0 };
    let installer = Installer::new(
        Packing::Stored,
        vec![file("{app}\\a.dll", b"one"), file("{app}\\A.DLL", b"two"), file("{app}\\a~2.dll", b"three")],
    );
    let path = write(&scratch, &installer);
    let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
    let paths: Vec<&str> = listing.entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, ["{app}/a.dll", "{app}/A~2.DLL", "{app}/a~2~2.dll"]);
    let out = scratch.join("out");
    assert_eq!(extract(&path, At::default(), &[], &out, &[], Limits::default()).unwrap().report.files, 3);
    assert_eq!(std::fs::read(out.join("{app}/a~2~2.dll")).unwrap(), b"three");
}

#[test]
fn files_read_back_with_calls_restored_and_checksums_checked() {
    for packing in [Packing::Lzma2, Packing::Lzma, Packing::Zlib, Packing::Stored] {
        let scratch = Scratch::new("inno-read");
        let path = write(&scratch, &Installer::new(packing, files()));
        // Asked for out of chunk order: the image reads them front to back.
        let selected =
            rampage_unpack::read_chosen(&path, At::default(), &[], Limits::default(), &mut |_| vec![4, 1, 0, 3, 2])
                .unwrap();
        let expected = files();
        assert_eq!(selected.contents.len(), 5);
        for (index, content) in &selected.contents {
            assert!(*content == expected[*index].content, "entry {index} with {packing:?}");
        }
        let out = scratch.join("out");
        let extraction = extract(&path, At::default(), &[], &out, &[], Limits::default()).unwrap();
        assert_eq!(extraction.report.files, 5);
        assert_eq!(std::fs::read(out.join("{app}/bin/tool.dll")).unwrap(), expected[0].content);
        assert_eq!(std::fs::read(out.join("{app}/helper.exe")).unwrap(), expected[4].content);
        assert_eq!(extraction.report.executables.len(), 2);
    }
}

#[test]
fn the_six_four_layout_reads_with_sha256() {
    let scratch = Scratch::new("inno-64");
    let mut installer = Installer::new(Packing::Lzma2, files());
    installer.banner = "Inno Setup Setup Data (6.4.0)";
    installer.six_four = true;
    let path = write(&scratch, &installer);
    let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
    assert!(listing.layers[0].notes.iter().any(|note| note.contains("SHA-256")), "{:?}", listing.layers[0].notes);
    let selected = read_entries(&path, At::default(), &[], Limits::default(), &mut |_| true).unwrap();
    assert_eq!(selected.contents.len(), 5);
    assert_eq!(selected.contents[4].1, files()[4].content);
}

#[test]
fn entries_sharing_one_data_entry_decompress_it_once() {
    let scratch = Scratch::new("inno-shared");
    let mut installer = Installer::new(Packing::Lzma2, files());
    installer.shared = (0..300).map(|n| (format!("{{app}}\\copies\\{n}.exe"), 4)).collect();
    let path = write(&scratch, &installer);
    let started = std::time::Instant::now();
    let out = scratch.join("out");
    let extraction = extract(&path, At::default(), &[], &out, &[], Limits::default()).unwrap();
    assert_eq!(extraction.report.files, 305);
    assert_eq!(std::fs::read(out.join("{app}/copies/299.exe")).unwrap(), files()[4].content);
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
}

#[test]
fn restarting_a_chunk_again_and_again_is_refused() {
    // 400 entries share a file at the end of a 4 MiB chunk; reading only each one's head never completes a read,
    // so every entry restarts the chunk. The image's decompression cap stops that.
    let scratch = Scratch::new("inno-restart");
    let filler = File { destination: "{app}\\filler.bin", content: vec![0x41; 4 << 20], call_filter: false, chunk: 0 };
    let tail = File { destination: "{app}\\tail.bin", content: vec![0x42; 200_000], call_filter: false, chunk: 0 };
    let mut installer = Installer::new(Packing::Zlib, vec![filler, tail]);
    installer.shared = (0..400).map(|n| (format!("{{app}}\\{n}.bin"), 1)).collect();
    let path = write(&scratch, &installer);
    let outcome = with_image(&path, At::default(), &[], Limits::default(), |image, budget| {
        for index in 2..image.entries().len() {
            let result = image.read(index, budget, &mut |_| Err(UnpackError::Invalid("head read".to_owned())));
            if let Err(UnpackError::Limit(reason)) = result {
                return Some((index, reason));
            }
        }
        None
    })
    .unwrap();
    let (index, reason) = outcome.expect("the cap refuses the restarts");
    assert!(index < 40, "refused only at entry {index}");
    // The cap, or the ratio meter, which now counts a restarted chunk as output only.
    assert!(reason.contains("decompress"), "{reason}");
}

#[test]
fn corrupt_data_fails_its_checksum() {
    let scratch = Scratch::new("inno-corrupt");
    let path = scratch.join("setup.exe");
    let mut image = Installer::new(Packing::Stored, files()).build();
    // The readme's first byte, in the stored first chunk after the DLL.
    image[0x400 + 4 + 150_000] ^= 0xff;
    std::fs::write(&path, &image).unwrap();
    let error =
        read_entries(&path, At::default(), &[], Limits::default(), &mut |entry| entry.path == "{app}/readme.txt")
            .unwrap_err();
    assert!(error.to_string().contains("does not match its SHA-1"), "{error}");
}

#[test]
fn older_releases_and_encrypted_data_are_refused_by_name() {
    let scratch = Scratch::new("inno-refuse");
    let mut old = Installer::new(Packing::Lzma2, files());
    old.banner = "Inno Setup Setup Data (5.5.9) (u)";
    let path = write(&scratch, &old);
    // Not an image to the format checks: it stays the program it is.
    assert_eq!(rampage_unpack::sniff(&path), None);
    let error = list(&path, At::default(), &[], Limits::default()).unwrap_err();
    assert!(error.to_string().contains("Inno Setup 5.5.9 installer: only 6.0 to 6.4"), "{error}");

    let mut newer = Installer::new(Packing::Lzma2, files());
    newer.revision = 2;
    let path = write(&scratch, &newer);
    assert_eq!(rampage_unpack::sniff(&path), None);
    let error = list(&path, At::default(), &[], Limits::default()).unwrap_err();
    assert!(error.to_string().contains("revision 2"), "{error}");

    let mut locked = Installer::new(Packing::Lzma2, files());
    locked.encrypted = true;
    let path = write(&scratch, &locked);
    let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
    assert!(listing.layers[0].notes.iter().any(|note| note.contains("password-protected")));
    let error = read_entries(&path, At::default(), &[], Limits::default(), &mut |entry| entry.size == 8).unwrap_err();
    assert!(error.to_string().contains("is encrypted"), "{error}");
}

#[test]
fn damaged_setup_records_are_errors_not_panics() {
    let scratch = Scratch::new("inno-damaged");
    let base = Installer::new(Packing::Stored, files());
    let (records, _) = base.records(&[(0, 0, 0); 5]);
    let mut refused = 0;
    // Bytes of the setup records changed under valid block CRCs, so the record parser sees them.
    for at in (0..records.len()).step_by(7) {
        for value in [0x01, 0x80, 0xff] {
            let mut damaged = Installer::new(Packing::Stored, files());
            damaged.mangle = Some((at, value));
            let path = write(&scratch, &damaged);
            match list(&path, At::default(), &[], Limits::default()) {
                Ok(_) => {
                    // A changed string or flag may still parse; what it lists reads or is refused cleanly.
                    let _ = read_entries(&path, At::default(), &[], Limits::default(), &mut |_| true);
                }
                Err(UnpackError::Io { action, .. }) => panic!("an I/O error ({action}) at byte {at}"),
                Err(_) => refused += 1,
            }
        }
    }
    assert!(refused > 50, "only {refused} damaged headers were refused");
    // A truncated image is refused too.
    let image = base.build();
    for len in [0x300, 0x400, image.len() / 2, image.len() - 1] {
        let path = scratch.join("cut.exe");
        std::fs::write(&path, &image[..len]).unwrap();
        assert!(list(&path, At::default(), &[], Limits::default()).is_err(), "cut at {len}");
    }
    let mut table = image.clone();
    table[TABLE_AT + 32] ^= 1;
    let path = scratch.join("table.exe");
    std::fs::write(&path, &table).unwrap();
    let error = list(&path, At::default(), &[], Limits::default()).unwrap_err();
    assert!(error.to_string().contains("checksum"), "{error}");
}

#[test]
fn an_installer_inside_a_zip_opens_as_an_inner_image() {
    let scratch = Scratch::new("inno-nested");
    let path = scratch.join("download.zip");
    let installer = Installer::new(Packing::Lzma2, files()).build();
    std::fs::write(&path, crate::zip::zip(&[("setup.exe", &installer, true)], None)).unwrap();
    let inner = vec!["setup.exe".to_owned()];
    let listing = list(&path, At::default(), &inner, Limits::default()).unwrap();
    assert_eq!(listing.layers.iter().map(|layer| layer.format).collect::<Vec<_>>(), [Format::Zip, Format::InnoSetup]);
    let selected =
        read_entries(&path, At::default(), &inner, Limits::default(), &mut |entry| entry.path == "{app}/bin/tool.dll")
            .unwrap();
    assert_eq!(selected.contents[0].1, files()[0].content);
}
