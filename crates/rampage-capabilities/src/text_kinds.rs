//! What a string looks like: a filesystem path, a device node, a URL or a printf-style format. Shape only: a match
//! says the text has the form, not that the program opens, fetches or formats it.

use serde::{Deserialize, Serialize};

// A shape a string can have, as `list_strings` filters by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TextKind {
    // The whole string is a path: absolute, or relative with a slash (`./x`, `lib/x.so`), with no spaces.
    Path,
    // The string names a device node (`/dev/...`), alone or inside a message or command.
    Device,
    // The string holds a `scheme://` URL.
    Url,
    // The string holds a printf-style conversion (`%d`, `%08x`, `%s`).
    Format,
}

impl TextKind {
    /// Whether `text` has this shape.
    pub fn matches(self, text: &str) -> bool {
        match self {
            Self::Path => is_path(text),
            Self::Device => path_tokens(text).any(|token| token.starts_with("/dev/") && token.len() > "/dev/".len()),
            Self::Url => is_url(text),
            Self::Format => has_format_conversion(text),
        }
    }
}

/// Characters a path holds besides ASCII letters and digits.
fn path_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "._-/+~%@:,=$".contains(character)
}

/// Whether `text` as a whole is a filesystem path.
pub fn is_path(text: &str) -> bool {
    if text.is_empty() || !text.contains('/') || !text.chars().all(path_character) || text.contains("//") {
        return false;
    }
    // A segment with two letters in a row, so `1/2` and `%s/%s` are not paths.
    let wordy = text.split('/').any(|segment| {
        let mut previous = None;
        segment.chars().any(|character| {
            let pair =
                character.is_ascii_alphabetic() && previous.is_some_and(|before: char| before.is_ascii_alphabetic());
            previous = Some(character);
            pair
        })
    });
    if !wordy {
        return false;
    }
    let plain_name = |segment: &str| {
        !segment.is_empty()
            && segment.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || "_-.".contains(character)
            })
    };
    if let Some(rest) = text.strip_prefix('/') {
        // One mixed-case segment (`/vGVN`) is more often packed bytes than a root entry.
        return rest.starts_with(|character: char| character.is_ascii_alphanumeric() || "._".contains(character))
            && (rest.contains('/') || plain_name(rest));
    }
    if ["./", "../", "~/"].iter().any(|prefix| text.starts_with(prefix)) {
        return true;
    }
    // A relative path has a file extension after a directory, or three segments under a lowercase directory:
    // `and/or`, `read/write` and MIME types (`text/html`) have neither, Base64 runs hold `+` or `=`.
    if text.contains(['+', '=']) || text.ends_with('/') {
        return false;
    }
    let segments: Vec<&str> = text.split('/').collect();
    if MIME_TYPES.contains(&segments[0]) {
        return false;
    }
    let extension = segments.last().and_then(|last| last.rsplit_once('.')).is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && (1..=5).contains(&extension.len())
            && extension.chars().all(|character| character.is_ascii_alphanumeric())
    });
    (segments.len() >= 2 && extension) || (segments.len() >= 3 && plain_name(segments[0]))
}

/// The top-level MIME types: `text/html` is no path.
const MIME_TYPES: [&str; 9] =
    ["application", "audio", "font", "image", "message", "model", "multipart", "text", "video"];

/// Device nodes nearly every program names (sinks, randomness, logging, its own terminal): no hardware it drives.
const ORDINARY_DEVICES: [&str; 12] = [
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/console",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/full",
    "/dev/log",
    "/dev/ptmx",
];
/// Directories whose entries every program may name (descriptors, shared memory, pseudo-terminals, cgroups, CPU
/// and memory-manager tuning, the process's own `/proc` entries).
const ORDINARY_DIRECTORIES: [&str; 7] =
    ["/dev/fd", "/dev/shm", "/dev/pts", "/sys/fs/cgroup", "/sys/devices/system/cpu", "/sys/kernel/mm", "/proc/self"];
/// sysfs directories that describe devices.
const HARDWARE_SYSFS: [&str; 5] = ["/sys/class", "/sys/bus", "/sys/devices", "/sys/block", "/sys/firmware"];

/// Whether the absolute path `path` is `directory` or lies under it.
fn under(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether the absolute path `token` is one every program names (see [`ORDINARY_DEVICES`] and
/// [`ORDINARY_DIRECTORIES`]), with or without a trailing slash.
pub fn ordinary_path(token: &str) -> bool {
    let token = token.trim_end_matches('/');
    ORDINARY_DEVICES.contains(&token) || ORDINARY_DIRECTORIES.iter().any(|directory| under(token, directory))
}

/// Whether the absolute path `token` names a device node or a sysfs file a program drives hardware through: a
/// `/dev/` entry or a path under sysfs's device directories, unless [`ordinary_path`].
pub fn hardware_path(token: &str) -> bool {
    let device = token.strip_prefix("/dev/").is_some_and(|rest| !rest.trim_end_matches('/').is_empty());
    let sysfs = HARDWARE_SYSFS.iter().any(|directory| under(token, directory)) && token.len() > "/sys/".len();
    (device || sysfs) && !ordinary_path(token)
}

/// The absolute-path tokens inside `text` (a message, or a shell command): runs of path characters starting with
/// `/` after a start, a space or a shell metacharacter.
pub fn path_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| character.is_whitespace() || "<>|;&'\"`()=".contains(character))
        .filter(|token| token.starts_with('/') && token.len() > 1)
        .map(|token| token.trim_end_matches([',', ':', '.']))
        .filter(|token| token.chars().all(path_character))
}

/// Whether `text` holds a `scheme://rest` URL.
pub fn is_url(text: &str) -> bool {
    text.match_indices("://").any(|(at, _)| {
        let scheme: String = text[..at]
            .chars()
            .rev()
            .take_while(|character| character.is_ascii_alphanumeric() || "+.-".contains(*character))
            .collect();
        let rest = &text[at + 3..];
        (2..=16).contains(&scheme.len())
            && scheme.chars().last().is_some_and(|first| first.is_ascii_alphabetic())
            && rest.starts_with(|character: char| character.is_ascii_alphanumeric() || "[%".contains(character))
    })
}

/// Conversions only `strftime` has: a string holding one is a date format, not a printf one.
/// (`%z` and `%j` are left out: printf has `%zu` and `%jd`.)
const STRFTIME: [&str; 9] = ["%Y", "%m", "%H", "%M", "%S", "%y", "%b", "%B", "%T"];

/// Whether `text` holds a printf conversion: `%`, flags (a space too), width, precision, a length modifier and a
/// conversion letter not followed by two more letters (`50%off` is a word). `%%` alone is no conversion, nor is a
/// URL's percent-encoded byte (`%2F`); a `strftime` format (`%Y-%m-%d`) is not counted.
pub fn has_format_conversion(text: &str) -> bool {
    // Two of them, since glibc's printf has `%m` (the errno text) too.
    if STRFTIME.iter().filter(|conversion| text.contains(*conversion)).count() >= 2 {
        return false;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }
        let mut at = index + 1;
        if bytes.get(at) == Some(&b'%') {
            index = at + 1;
            continue;
        }
        let encoded = bytes.get(at).is_some_and(u8::is_ascii_digit)
            && bytes.get(at + 1).is_some_and(|byte| matches!(byte, b'A'..=b'F'));
        if encoded {
            index = at + 2;
            continue;
        }
        while bytes.get(at).is_some_and(|byte| b"-+ #0'".contains(byte)) {
            at += 1;
        }
        let skip_number = |mut at: usize| {
            if bytes.get(at) == Some(&b'*') {
                return at + 1;
            }
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            at
        };
        at = skip_number(at);
        if bytes.get(at) == Some(&b'.') {
            at = skip_number(at + 1);
        }
        while bytes.get(at).is_some_and(|byte| b"hljztLqZ".contains(byte)) {
            at += 1;
        }
        let word = bytes.get(at + 1..at + 3).is_some_and(|after| after.iter().all(u8::is_ascii_alphabetic));
        if bytes.get(at).is_some_and(|byte| b"diouxXeEfFgGaAcspn".contains(byte)) && !word {
            return true;
        }
        index += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_whole_strings_without_spaces() {
        for path in [
            "/tmp",
            "/dev/ttyS1",
            "/sys/class/gpio/export",
            "/proc/%d/stat",
            "./run.sh",
            "lib/libfoo.so",
            "share/app/data",
        ] {
            assert!(is_path(path), "{path}");
        }
        for text in [
            ";/svm",
            "/vGVN",
            "1/2",
            "%s/%s",
            "open /tmp/x failed",
            "Zm9vYmFy/YmF6+Q==",
            "AbCd/EfGh",
            "/",
            "a//b",
            "and/or",
            "on/off",
            "read/write",
            "application/json",
            "text/html",
            "config/app",
        ] {
            assert!(!is_path(text), "{text}");
        }
    }

    #[test]
    fn ordinary_and_hardware_paths() {
        for path in
            ["/dev/null", "/dev/log", "/dev/ptmx", "/dev/shm", "/dev/pts/", "/sys/fs/cgroup/memory", "/proc/self/exe"]
        {
            assert!(ordinary_path(path) && !hardware_path(path), "{path}");
        }
        for path in ["/sys/devices/system/cpu/online", "/sys/kernel/mm/transparent_hugepage/enabled"] {
            assert!(!hardware_path(path), "{path}");
        }
        for path in ["/dev/ttyS1", "/sys/class/gpio/export", "/sys/bus/i2c/devices", "/sys/devices/platform/x"] {
            assert!(hardware_path(path), "{path}");
        }
    }

    #[test]
    fn device_nodes_are_found_inside_messages_and_commands() {
        assert!(TextKind::Device.matches("/dev/ttyS1"));
        assert!(TextKind::Device.matches("cannot open /dev/i2c-0: %s"));
        assert!(TextKind::Device.matches("echo 1 > /dev/watchdog"));
        assert!(!TextKind::Device.matches("/dev/"));
        assert!(!TextKind::Device.matches("/sys/class/gpio/export"));
    }

    #[test]
    fn urls_need_a_scheme_and_a_host() {
        assert!(is_url("https://example.com/x"));
        assert!(is_url("connect to mqtt://broker:1883"));
        assert!(!is_url("://nothing"));
        assert!(!is_url("a://b"));
    }

    #[test]
    fn format_strings_hold_a_conversion() {
        for text in
            ["%d", "value: %08x\n", "%-10s|", "%.*f", "%lld", "%zu bytes", "% d", "%dx%d", "open failed: %m (%d)"]
        {
            assert!(has_format_conversion(text), "{text}");
        }
        for text in ["100%", "100%%", "no conversion", "%", "50% done", "50%off", "/a%2Fb", "%Y-%m-%d %H:%M"] {
            assert!(!has_format_conversion(text), "{text}");
        }
    }
}
