//! MIDI System Exclusive (SysEx) streams: back-to-back `F0 <manufacturer ID> <data bytes below 0x80> F7` messages,
//! as firmware updates for MIDI devices are shipped. The scan reports the framing (message count, the header prefix
//! every message shares and the commands after it, the length distribution, a per-message checksum scheme when one
//! fits every message, and a message counter in the header); unpacking the 7-bit payloads is `decode_file_range`'s
//! `sysex` codec. Manufacturer IDs are reported as bytes, never named.

use serde::Serialize;

pub const SYSEX_START: u8 = 0xf0;
pub const SYSEX_END: u8 = 0xf7;
/// The longest shared header prefix reported.
const MAX_PREFIX: usize = 16;
/// Message lengths and commands listed, most frequent first.
const MAX_LISTED: usize = 4;
/// The furthest from a message's start a checksummed span may begin.
const MAX_CHECKSUM_START: usize = 8;
/// Messages a header counter is looked for in.
const COUNTER_SAMPLE: usize = 64;
/// Messages kept for inferring the checksum, counter and length field; counts and checks cover every message.
const SAMPLE: usize = 4096;
/// The most distinct values the byte after the common prefix takes when it is a command.
const MAX_COMMANDS: usize = 8;

/// One run of a message length (or of a command), with how many messages have it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Count<T> {
    pub value: T,
    pub messages: usize,
}

/// A checksum byte before every message's F7 that one rule computes from the bytes before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SysexChecksum {
    /// `xor` (of the bytes, low 7 bits), `sum` (low 7 bits of their sum) or `twos_complement` ((128 - sum) mod
    /// 128).
    pub kind: &'static str,
    /// The first byte covered, counted from the message's F0 (0 is the F0 itself); the span ends before the
    /// checksum byte.
    pub from: usize,
}

/// A message counter in the header of the most common command's messages: `width` bytes at `offset` (from F0)
/// whose 7-bit value rises by one from message to message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SysexCounter {
    pub offset: usize,
    pub width: usize,
    /// `little` (low 7 bits first) or `big`.
    pub order: &'static str,
}

/// A header field just before the payload of the main command's messages whose 7-bit value gives the payload's
/// length: in bytes, in 5-byte groups (7-bit words), or as the bytes it unpacks to 8-to-7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SysexLengthField {
    pub offset: usize,
    pub width: usize,
    pub order: &'static str,
    /// `bytes`, `groups_of_5` or `eight_to_seven_bytes`.
    pub unit: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SysexStream {
    /// File offset of the first F0.
    pub offset: u64,
    /// Bytes from the first F0 through the last F7.
    pub length: u64,
    pub messages: usize,
    /// The bytes every message starts with, F0 included (at most 16).
    #[serde(serialize_with = "hex_bytes")]
    pub common_prefix: Vec<u8>,
    /// The byte after the common prefix (the command, as a rule), most frequent first, with its message count.
    pub commands: Vec<Count<u8>>,
    /// The command most messages carry: the byte after the common prefix when it is no counter, more than one
    /// message carries it, and it takes few values (or this one covers most messages).
    #[serde(skip)]
    pub main_command: Option<u8>,
    pub min_length: usize,
    pub max_length: usize,
    /// Message lengths (F0 through F7), most frequent first.
    pub lengths: Vec<Count<usize>>,
    pub distinct_lengths: usize,
    /// Always true for a stream the scan accepts: every byte between F0 and F7 is below 0x80, so payloads are
    /// 7-bit packed.
    pub payload_7bit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<SysexChecksum>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter: Option<SysexCounter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length_field: Option<SysexLengthField>,
}

/// The message starting at `at` (an F0): its end past the F7, or None when a byte of 0x80 or more other than F7
/// comes first, or no manufacturer byte.
pub fn message_end(bytes: &[u8], at: usize) -> Option<usize> {
    if bytes.get(at) != Some(&SYSEX_START) || *bytes.get(at + 1)? >= 0x80 {
        return None;
    }
    let length = bytes[at + 1..].iter().position(|&byte| byte >= 0x80)?;
    let end = at + 1 + length;
    (bytes[end] == SYSEX_END).then_some(end + 1)
}

/// The well-formed messages from `bytes[0]`, back to back: (start, end past F7).
pub fn messages(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let end = message_end(bytes, at)?;
        let span = (at, end);
        at = end;
        Some(span)
    })
}

/// The SysEx stream starting at `bytes[0]` (file offset `file_offset`): consecutive well-formed messages, at least
/// two, or one that fills `bytes`. None otherwise. Walks the messages a few times rather than holding them, so
/// memory stays small however many there are; the checksum, counter and length field are inferred from the first
/// [`SAMPLE`] messages and the checksum and length field then checked on all.
pub fn scan(bytes: &[u8], file_offset: u64) -> Option<SysexStream> {
    let mut sample: Vec<&[u8]> = Vec::new();
    let mut count = 0usize;
    let mut at = 0;
    let mut lengths = std::collections::BTreeMap::new();
    let mut prefix = MAX_PREFIX;
    let first = bytes.get(..message_end(bytes, 0)?)?;
    for (start, end) in messages(bytes) {
        let message = &bytes[start..end];
        count += 1;
        at = end;
        *lengths.entry(message.len()).or_insert(0usize) += 1;
        prefix = message.iter().zip(first).take(prefix).take_while(|(a, b)| a == b).count();
        if sample.len() < SAMPLE {
            sample.push(message);
        }
    }
    if count < 2 && !(count == 1 && at == bytes.len() && at >= 16) {
        return None;
    }
    let min_length = *lengths.keys().next()?;
    let max_length = *lengths.keys().next_back()?;
    let mut lengths = sorted(lengths);
    let distinct_lengths = lengths.len();
    // Every message, again: the bytes after the prefix, and which sampled checksum rules hold for all.
    let mut commands = std::collections::BTreeMap::new();
    let mut rules = checksums(&sample);
    for (start, end) in messages(bytes) {
        let message = &bytes[start..end];
        if let Some(&byte) = message.get(prefix).filter(|&&byte| byte < 0x80) {
            *commands.entry(byte).or_insert(0usize) += 1;
        }
        rules.retain(|rule| rule.holds(message));
    }
    let checksum = rules.first().map(|rule| SysexChecksum { kind: rule.kind, from: rule.from });
    let mut commands = sorted(commands);
    // A counter right after the prefix differs from message to message: that byte is no command. Nor is a byte of
    // many values none of which most messages carry.
    let main_command = commands
        .first()
        .filter(|top| top.messages > 1)
        .filter(|top| commands.len() <= MAX_COMMANDS || top.messages * 2 > count)
        .filter(|_| counter(&sample, prefix, prefix + 1).is_none())
        .map(|top| top.value);
    let is_main = |message: &[u8]| main_command.is_none_or(|command| message.get(prefix) == Some(&command));
    let main: Vec<&[u8]> = sample.iter().copied().filter(|message| is_main(message)).collect();
    // A counter differs between messages, so it starts after the common prefix (and the command).
    let after = prefix + usize::from(main_command.is_some());
    let counter = counter(&main, after, after + 4);
    let trailer = if checksum.is_some() { 2 } else { 1 };
    let length_field = length_field(&main, after, trailer).filter(|field| {
        messages(bytes).map(|(start, end)| &bytes[start..end]).filter(|message| is_main(message)).all(|message| {
            // A message too short for the header carries no payload, and the decode skips it.
            message.len() < field.offset + field.width + trailer || field.fits(message, trailer)
        })
    });
    commands.truncate(MAX_LISTED);
    lengths.truncate(MAX_LISTED);
    Some(SysexStream {
        offset: file_offset,
        length: at as u64,
        messages: count,
        common_prefix: first[..prefix].to_vec(),
        commands,
        main_command,
        min_length,
        max_length,
        lengths,
        distinct_lengths,
        payload_7bit: true,
        checksum,
        counter,
        length_field,
    })
}

fn hex_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&rampage_arch::hex::bytes(bytes))
}

/// Counted values, most frequent first (then lowest).
fn sorted<T: Ord + Copy>(counts: std::collections::BTreeMap<T, usize>) -> Vec<Count<T>> {
    let mut counts: Vec<Count<T>> = counts.into_iter().map(|(value, messages)| Count { value, messages }).collect();
    counts.sort_by_key(|count| std::cmp::Reverse(count.messages));
    counts
}

/// A checksum rule and the first byte it covers.
struct Rule {
    kind: &'static str,
    from: usize,
    compute: fn(&[u8]) -> u8,
}

impl Rule {
    fn holds(&self, message: &[u8]) -> bool {
        message.len() >= self.from + 3
            && (self.compute)(&message[self.from..message.len() - 2]) == message[message.len() - 2]
    }
}

/// The checksum rules every sampled message of three bytes or more after F0 agrees with, in order of preference.
fn checksums(messages: &[&[u8]]) -> Vec<Rule> {
    let Some(shortest) = messages.iter().map(|message| message.len()).min() else { return Vec::new() };
    // A checksum needs a byte to cover besides itself and the F7.
    let Some(last_start) = shortest.checked_sub(3).map(|last| last.min(MAX_CHECKSUM_START)) else { return Vec::new() };
    let rules: [ChecksumRule; 3] = [
        ("xor", |span| span.iter().fold(0, |x, &b| x ^ b) & 0x7f),
        ("sum", |span| span.iter().fold(0u8, |x, &b| x.wrapping_add(b)) & 0x7f),
        ("twos_complement", |span| 0u8.wrapping_sub(span.iter().fold(0u8, |x, &b| x.wrapping_add(b))) & 0x7f),
    ];
    rules
        .into_iter()
        .flat_map(|(kind, compute)| (0..=last_start).map(move |from| Rule { kind, from, compute }))
        .filter(|rule| messages.iter().all(|message| rule.holds(message)))
        .collect()
}

/// A checksum rule: its name and the byte it gives for a message's checked bytes.
type ChecksumRule = (&'static str, fn(&[u8]) -> u8);
/// A length unit: its name and whether a field value fits a payload length.
type LengthUnit = (&'static str, fn(u32, usize) -> bool);

/// The 7-bit value of a `width`-byte field at `offset` of `message`, low byte first when `little`.
fn field_value(message: &[u8], offset: usize, width: usize, little: bool) -> Option<u32> {
    let field = message.get(offset..offset + width)?;
    Some(match (width, little) {
        (1, _) => u32::from(field[0]),
        (_, true) => u32::from(field[0]) | u32::from(field[1]) << 7,
        _ => u32::from(field[0]) << 7 | u32::from(field[1]),
    })
}

const LENGTH_UNITS: [LengthUnit; 3] = [
    ("bytes", |value, payload| value as usize == payload),
    ("groups_of_5", |value, payload| value as usize * 5 == payload),
    ("eight_to_seven_bytes", |value, payload| value as usize == payload - payload.div_ceil(8)),
];

impl SysexLengthField {
    /// Whether the field of `message` gives the length of its payload, which runs from the field's end to
    /// `trailer` bytes before the message's end (a non-empty payload).
    pub fn fits(&self, message: &[u8], trailer: usize) -> bool {
        let header = self.offset + self.width;
        let payload = message.len().checked_sub(header + trailer).filter(|&payload| payload > 0);
        let value = field_value(message, self.offset, self.width, self.order == "little");
        let Some((_, fits)) = LENGTH_UNITS.iter().find(|(unit, _)| *unit == self.unit) else { return false };
        matches!((value, payload), (Some(value), Some(payload)) if fits(value, payload))
    }
}

/// A field in the four header bytes from `from`, right before the payload, that gives every message's payload
/// length (the payload then ends `trailer` bytes before the message's end).
fn length_field(messages: &[&[u8]], from: usize, trailer: usize) -> Option<SysexLengthField> {
    if messages.len() < 2 {
        return None;
    }
    for header in from + 1..=from + 4 {
        for (width, order) in [(2, "little"), (2, "big"), (1, "little")] {
            let Some(offset) = header.checked_sub(width).filter(|&offset| offset >= from) else { continue };
            for (unit, _) in LENGTH_UNITS {
                let field = SysexLengthField { offset, width, order, unit };
                if messages.iter().all(|message| field.fits(message, trailer)) {
                    return Some(field);
                }
            }
        }
    }
    None
}

/// A one- or two-byte field at an offset in `from..until` of the first messages that counts them up by one.
fn counter(messages: &[&[u8]], from: usize, until: usize) -> Option<SysexCounter> {
    let sample = &messages[..messages.len().min(COUNTER_SAMPLE)];
    if sample.len() < 3 {
        return None;
    }
    for offset in from..until {
        for (width, order) in [(2, "little"), (2, "big"), (1, "little")] {
            let values: Option<Vec<u32>> =
                sample.iter().map(|message| field_value(message, offset, width, order == "little")).collect();
            if values.is_some_and(|values| values.windows(2).all(|pair| pair[1] == pair[0] + 1)) {
                return Some(SysexCounter { offset, width, order });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Messages `F0 00 01 02 <command> <count lo> <count hi> <payload> <xor> F7`.
    fn stream(payloads: &[&[u8]]) -> Vec<u8> {
        let mut file = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            let mut message = vec![0xf0, 0x00, 0x01, 0x02, 0x7e, index as u8 & 0x7f, (index >> 7) as u8];
            message.extend(*payload);
            message.push(message.iter().fold(0, |x, &b| x ^ b) & 0x7f);
            message.push(0xf7);
            file.extend(message);
        }
        file
    }

    #[test]
    fn a_sysex_stream_reports_framing_checksum_and_counter() {
        let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55];
        let file = stream(&[&payload, &payload, &payload, &payload[..2]]);
        let found = scan(&file, 0).unwrap();
        assert_eq!(found.messages, 4);
        assert_eq!(found.length, file.len() as u64);
        assert_eq!(found.common_prefix, [0xf0, 0x00, 0x01, 0x02, 0x7e]);
        assert_eq!(found.lengths[0], Count { value: 14, messages: 3 });
        assert_eq!(found.checksum, Some(SysexChecksum { kind: "xor", from: 0 }));
        assert_eq!(found.counter, Some(SysexCounter { offset: 5, width: 2, order: "little" }));
        // A byte of 0x80 or more inside a message ends the stream there.
        let mut broken = file.clone();
        broken[16] = 0x90;
        assert!(scan(&broken, 0).is_none());
        assert!(scan(&[0xf0, 0x00, 0xf7], 0).is_none());
    }

    #[test]
    fn a_counter_after_a_uniform_command_is_no_command() {
        let payload = [0x11u8; 40];
        let payloads: Vec<&[u8]> = (0..300).map(|_| &payload[..]).collect();
        let found = scan(&stream(&payloads), 0).unwrap();
        assert_eq!(found.messages, 300);
        assert_eq!(found.common_prefix, [0xf0, 0x00, 0x01, 0x02, 0x7e]);
        assert_eq!(found.main_command, None);
        assert_eq!(found.counter, Some(SysexCounter { offset: 5, width: 2, order: "little" }));
        assert_eq!(found.lengths, [Count { value: 49, messages: 300 }]);
    }
}
