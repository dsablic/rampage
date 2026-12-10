//! IFF-style chunked containers: `FORM` (EA IFF 85, big-endian) and `RIFF` (little-endian; `RIFX` big-endian), a
//! 32-bit length and a four-character form type, then chunks of a four-character tag, a 32-bit length and the
//! payload, padded to an even length. Update files of many devices use this shape with their own tags. Only the
//! top level is listed: a `LIST` or nested `FORM` chunk is one chunk.

use serde::Serialize;

/// The most chunks listed; the rest are counted.
pub const MAX_CHUNKS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IffChunk {
    pub tag: String,
    /// File offset of the chunk header.
    pub offset: u64,
    /// The payload length the header records (without the pad byte).
    pub length: u32,
    pub payload_offset: u64,
    /// The codec whose stream header starts the payload, when a caller checked (the parser leaves it unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_codec: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IffContainer {
    pub offset: u64,
    /// `FORM`, `RIFF` or `RIFX`.
    pub magic: String,
    /// `big` or `little`.
    pub byte_order: &'static str,
    pub form_type: String,
    /// The length the header records, from the form type on.
    pub length: u32,
    /// Bytes from `offset` to the container's end (header and pad included).
    pub extent: u64,
    pub chunks: Vec<IffChunk>,
    /// Chunks walked, listed or not.
    pub chunk_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A chunk tag or form type: four printable ASCII characters, the first not a space.
fn tag(bytes: &[u8]) -> Option<String> {
    let tag = bytes.get(..4)?;
    (tag[0] != b' ' && tag.iter().all(|&byte| (0x20..0x7f).contains(&byte)))
        .then(|| String::from_utf8_lossy(tag).into_owned())
}

/// The container whose header starts `bytes` (file offset `file_offset`): the magic, a length of at least the form
/// type and one chunk header, a printable form type and first chunk tag. Chunks are walked to the recorded end or
/// the end of `bytes`; one whose tag is not printable or whose length runs past the end stops the walk with a note.
pub fn parse(bytes: &[u8], file_offset: u64) -> Option<IffContainer> {
    let magic = bytes.get(..4)?;
    let big = match magic {
        b"FORM" | b"RIFX" => true,
        b"RIFF" => false,
        _ => return None,
    };
    let word = |at: usize| -> Option<u32> {
        let word: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) })
    };
    let length = word(4)?;
    let form_type = tag(&bytes[8..])?;
    if length < 12 {
        return None;
    }
    let end = 8 + u64::from(length);
    let walk_end = usize::try_from(end).unwrap_or(usize::MAX).min(bytes.len());
    let mut notes = Vec::new();
    if end > bytes.len() as u64 {
        notes.push(format!(
            "the header records {:#x} bytes, {:#x} more than the file holds",
            end,
            end - bytes.len() as u64
        ));
    }
    let mut chunks = Vec::new();
    let mut chunk_count = 0;
    let mut at: usize = 12;
    while at.saturating_add(8) <= walk_end {
        let Some(chunk_tag) = tag(&bytes[at..]) else {
            notes.push(format!("the bytes at {:#x} are no chunk tag; the walk stops there", file_offset + at as u64));
            break;
        };
        let chunk_length = word(at + 4)?;
        let payload = at + 8;
        let next = payload as u64 + u64::from(chunk_length);
        if next > walk_end as u64 {
            notes.push(format!(
                "chunk {chunk_tag} at {:#x} runs {:#x} bytes past the container's end",
                file_offset + at as u64,
                next - walk_end as u64
            ));
        }
        chunk_count += 1;
        if chunks.len() < MAX_CHUNKS {
            chunks.push(IffChunk {
                tag: chunk_tag,
                offset: file_offset + at as u64,
                length: chunk_length,
                payload_offset: file_offset + payload as u64,
                payload_codec: None,
            });
        }
        at = next.checked_add(next & 1).and_then(|next| usize::try_from(next).ok()).unwrap_or(usize::MAX);
    }
    if chunks.is_empty() {
        return None;
    }
    if chunk_count > chunks.len() {
        notes.push(format!("{} chunks past the first {MAX_CHUNKS} are not listed", chunk_count - chunks.len()));
    }
    Some(IffContainer {
        offset: file_offset,
        magic: String::from_utf8_lossy(magic).into_owned(),
        byte_order: if big { "big" } else { "little" },
        form_type,
        length,
        extent: end + (end & 1),
        chunks,
        chunk_count,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_container_lists_its_chunks_with_padding() {
        let mut file = b"FORM\0\0\0\0TEST".to_vec();
        for (tag, payload) in [(b"HEAD", &[1u8, 2, 3][..]), (b"data", &[9; 8][..])] {
            file.extend(tag);
            file.extend((payload.len() as u32).to_be_bytes());
            file.extend(payload);
            if payload.len() % 2 == 1 {
                file.push(0);
            }
        }
        let length = (file.len() - 8) as u32;
        file[4..8].copy_from_slice(&length.to_be_bytes());
        let found = parse(&file, 0x100).unwrap();
        assert_eq!(found.form_type, "TEST");
        assert_eq!(found.extent, file.len() as u64);
        assert_eq!(found.chunks.len(), 2);
        assert_eq!((found.chunks[1].tag.as_str(), found.chunks[1].offset), ("data", 0x100 + 24));
        assert_eq!(found.chunks[1].payload_offset, 0x100 + 32);
        assert!(found.notes.is_empty(), "{:?}", found.notes);
        // RIFF is little-endian.
        let mut riff = b"RIFF".to_vec();
        riff.extend(12u32.to_le_bytes());
        riff.extend(b"WAVEfmt \0\0\0\0");
        assert_eq!(parse(&riff, 0).unwrap().chunks[0].tag, "fmt ");
        assert!(parse(b"FORM\0\0\0\x0c\x01\x02\x03\x04", 0).is_none());
    }
}
