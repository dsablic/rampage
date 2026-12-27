//! Images inside a compressed stream: `.tar.gz`, `.tar.xz`, `.cpio.gz`, `.img.zst` and the like. The stream is
//! unpacked into a temporary file, once per call, and the image in it is opened from there.

use std::cell::Cell;
use std::io::{self, BufRead, Read};

use crate::codec::{Codec, stream};
use crate::error::{Result, UnpackError};
use crate::image::{Format, detect_bytes};
use crate::limits::{Budget, account};
use crate::source::{Cursor, ReadAt, Source, Spool};

/// Decompressed bytes [`detect_bytes`] needs to recognise an image: the ext superblock's magic lies at 1080.
const IMAGE_HEAD: usize = 1088;
const CHUNK: usize = 64 * 1024;

const GZIP: &[u8] = b"\x1f\x8b\x08";
const XZ: &[u8] = b"\xfd7zXZ\0";
const ZSTD: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
/// The magics that follow a bzip2 header (`BZh1` to `BZh9`): of a block, and of the end of an empty stream.
const BZIP2_BLOCK: &[u8] = &[0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const BZIP2_END: &[u8] = &[0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
const BZIP2_SIGNATURE: usize = 10;

fn is_bzip2(head: &[u8]) -> bool {
    head.len() >= BZIP2_SIGNATURE
        && head.starts_with(b"BZh")
        && matches!(head[3], b'1'..=b'9')
        && (&head[4..BZIP2_SIGNATURE] == BZIP2_BLOCK || &head[4..BZIP2_SIGNATURE] == BZIP2_END)
}

/// A zstd frame decoders skip, as pzstd writes before its first one.
fn is_skippable(head: &[u8]) -> bool {
    head.len() >= 4 && head[0] & 0xf0 == 0x50 && head[1..4] == [0x2a, 0x4d, 0x18]
}

/// The compression whose magic number starts `head`.
pub(crate) fn compression(head: &[u8]) -> Option<Format> {
    if head.starts_with(GZIP) {
        Some(Format::Gzip)
    } else if head.starts_with(XZ) {
        Some(Format::Xz)
    } else if head.starts_with(ZSTD) || is_skippable(head) {
        Some(Format::Zstd)
    } else if is_bzip2(head) {
        Some(Format::Bzip2)
    } else {
        None
    }
}

/// What the start of `input` decompresses to, up to [`IMAGE_HEAD`] bytes, with its compression, and the error that
/// ended it early, if one did. `None` when no compression's magic number is there.
fn head(input: impl Read) -> Option<(Format, Vec<u8>, Option<UnpackError>)> {
    let consumed = Cell::new(0);
    let mut input = Input::new(input, &consumed);
    let format = compression(input.peek(BZIP2_SIGNATURE).ok()?)?;
    let mut head = Vec::with_capacity(IMAGE_HEAD);
    let outcome = streams(format, &mut input, &mut |chunk| {
        head.extend_from_slice(&chunk[..chunk.len().min(IMAGE_HEAD - head.len())]);
        if head.len() >= IMAGE_HEAD { Err(UnpackError::Invalid("head read".to_owned())) } else { Ok(()) }
    });
    let error = outcome.err().filter(|_| head.len() < IMAGE_HEAD);
    Some((format, head, error))
}

/// The compression of `input` when what it decompresses to starts an image other than a device tree (whose bytes
/// are read as data elsewhere). `input` may be cut short: the bytes it still gives decide.
pub(crate) fn detect(input: impl Read) -> Option<Format> {
    let (format, head, _) = head(input)?;
    crate::image::detect_plain(&head).filter(|image| *image != Format::DeviceTree).map(|_| format)
}

/// Why compressed data at the start of `source`, in which [`detect_source`] finds no image, is not read.
pub(crate) fn refusal(source: &dyn ReadAt) -> Option<UnpackError> {
    let (format, _, error) = head(Reader(source, 0))?;
    Some(error.unwrap_or_else(|| {
        UnpackError::Unsupported(format!(
            "{} data starts here, but what it decompresses to is no image or archive this reads",
            format.name()
        ))
    }))
}

/// Unpacks the `format` data in `source` into a temporary file, held to the per-file limit, the total and the
/// compression ratio, and returns it with what the layer record says about it.
pub(crate) fn unpack(source: &Source, format: Format, budget: &mut Budget) -> Result<(Source, Vec<String>)> {
    let consumed = Cell::new(0);
    let mut input = Input::new(Cursor::new(source.clone()), &consumed);
    let mut spool = Spool::new().map_err(|error| UnpackError::io("create a temporary file", error))?;
    let limit = budget.limits.max_file_bytes;
    let (mut written, mut accounted) = (0u64, 0u64);
    let count = streams(format, &mut input, &mut |chunk| {
        written += chunk.len() as u64;
        if written > limit {
            return Err(UnpackError::Limit(format!(
                "the {} data decompresses to more than max_file_bytes ({limit})",
                format.name()
            )));
        }
        account(consumed.get() - accounted, chunk.len() as u64)?;
        accounted = consumed.get();
        budget.charge_bytes(chunk.len() as u64)?;
        spool.append(chunk).map_err(|error| UnpackError::io("write a temporary file", error))
    })?;
    let mut notes = vec![format!("{} bytes compressed", consumed.get())];
    if count > 1 {
        notes.push(format!("{count} compressed streams, one after another"));
    }
    // Where a bzip2 stream ends is not known: its decoder reads whole blocks.
    let after = source.size() - consumed.get();
    if after > 0 && format != Format::Bzip2 {
        notes.push(format!("{after} bytes after the compressed data are not read"));
    }
    Ok((spool.into_source(), notes))
}

/// Decompresses the `format` streams at the start of `input`, one after another as the command-line tools do,
/// up to the first bytes that start no other. Returns how many there were.
fn streams<R: Read>(
    format: Format,
    input: &mut Input<'_, R>,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let corrupt =
        |error: &dyn std::fmt::Display| UnpackError::Invalid(format!("corrupt {} data: {error}", format.name()));
    let mut count = 0;
    loop {
        let head = input.peek(BZIP2_SIGNATURE).map_err(|error| UnpackError::io("read the image", error))?;
        if format == Format::Zstd && is_skippable(head) {
            let mut header = [0; 8];
            input.read_exact(&mut header).map_err(|error| corrupt(&error))?;
            let length = u64::from(u32::from_le_bytes(header[4..].try_into().expect("4 bytes")));
            let skipped = io::copy(&mut input.by_ref().take(length), &mut io::sink()).map_err(|e| corrupt(&e))?;
            if skipped != length {
                return Err(corrupt(&"a skippable frame is cut short"));
            }
            continue;
        }
        if compression(head) != Some(format) {
            break;
        }
        match format {
            Format::Gzip => pump(&mut flate2::bufread::GzDecoder::new(&mut *input), &corrupt, sink)?,
            // One stream at a time: the reader takes only zero padding and further streams after one, not the
            // signature or padding firmware puts there.
            Format::Xz => pump(&mut crate::codec::xz_stream(&mut *input), &corrupt, sink)?,
            Format::Zstd => {
                let mut decoder =
                    ruzstd::decoding::StreamingDecoder::new(&mut *input).map_err(|error| corrupt(&error))?;
                pump(&mut decoder, &corrupt, sink)?;
                let frame = decoder.into_frame_decoder();
                if frame.get_checksum_from_data().is_some_and(|stored| Some(stored) != frame.get_calculated_checksum())
                {
                    return Err(corrupt(&"checksum mismatch"));
                }
            }
            Format::Bzip2 => {
                let mut one = Bzip2Stream { input: &mut *input, started: false };
                pump(&mut stream(Codec::Bzip2, Box::new(&mut one))?, &corrupt, sink)?;
                io::copy(&mut one, &mut io::sink()).map_err(|error| UnpackError::io("read the image", error))?;
            }
            _ => return Err(UnpackError::Unsupported(format!("{} is no compression", format.name()))),
        }
        count += 1;
    }
    if count == 0 {
        return Err(corrupt(&"no stream starts here"));
    }
    Ok(count)
}

fn pump(
    reader: &mut dyn Read,
    corrupt: &dyn Fn(&dyn std::fmt::Display) -> UnpackError,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = vec![0; CHUNK];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => sink(&buffer[..read])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(corrupt(&error)),
        }
    }
}

/// A reader that can look ahead, counting the bytes taken from it in `consumed`.
struct Input<'a, R> {
    reader: R,
    buffer: Vec<u8>,
    start: usize,
    consumed: &'a Cell<u64>,
}

impl<'a, R: Read> Input<'a, R> {
    fn new(reader: R, consumed: &'a Cell<u64>) -> Self {
        Self { reader, buffer: Vec::new(), start: 0, consumed }
    }

    /// The bytes ahead, at least `count` of them unless the input ends first.
    fn peek(&mut self, count: usize) -> io::Result<&[u8]> {
        if self.buffer.len() - self.start < count {
            self.buffer.drain(..self.start);
            self.start = 0;
            let missing = CHUNK.max(count) - self.buffer.len();
            self.reader.by_ref().take(missing as u64).read_to_end(&mut self.buffer)?;
        }
        Ok(&self.buffer[self.start..])
    }
}

impl<R: Read> BufRead for Input<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.peek(1)
    }

    fn consume(&mut self, count: usize) {
        self.start += count;
        self.consumed.set(self.consumed.get() + count as u64);
    }
}

impl<R: Read> Read for Input<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ahead = self.fill_buf()?;
        let count = ahead.len().min(buf.len());
        buf[..count].copy_from_slice(&ahead[..count]);
        self.consume(count);
        Ok(count)
    }
}

/// One bzip2 stream: the input up to where the next one starts. The decoder ends at its stream's end without
/// saying where that was, so the next (pbzip2 writes one per block) is found by its 80-bit signature.
struct Bzip2Stream<'a, 'b, R> {
    input: &'a mut Input<'b, R>,
    started: bool,
}

impl<R: Read> Read for Bzip2Stream<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // The stream's own signature is passed over once, by handing out its first byte alone.
        let ahead = self.input.peek(buf.len().max(1) + BZIP2_SIGNATURE)?;
        let mut count = ahead.len().min(buf.len());
        if !self.started {
            self.started = true;
            count = count.min(1);
        } else if let Some(next) = (0..count).find(|&at| ahead[at] == b'B' && is_bzip2(&ahead[at..])) {
            count = next;
        }
        buf[..count].copy_from_slice(&ahead[..count]);
        self.input.consume(count);
        Ok(count)
    }
}

/// Whether the entry whose first bytes are `head` is an image, compressed or not. `head` may be too short to
/// decompress anything from (an xz chunk is up to 64 KiB, a bzip2 block up to 900 KB): `more` then reads a longer one.
pub(crate) fn detect_with(head: &[u8], more: impl FnOnce(usize) -> Option<Vec<u8>>) -> Option<Format> {
    /// Enough of any of the four for a first block.
    const PACKED_HEAD: usize = 1 << 20;
    detect_bytes(head).or_else(|| {
        compression(head)?;
        detect(more(PACKED_HEAD)?.as_slice())
    })
}

/// A source read from an offset on.
struct Reader<'a>(&'a dyn ReadAt, u64);

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = (self.0.size() - self.1).min(buf.len() as u64) as usize;
        self.0.read_at(self.1, &mut buf[..count])?;
        self.1 += count as u64;
        Ok(count)
    }
}

/// [`detect`] on a source.
pub(crate) fn detect_source(source: &dyn ReadAt) -> Option<Format> {
    detect(Reader(source, 0))
}
