//! Hardware the program drives through files: device nodes and sysfs paths it opens, and shell commands it runs
//! (`system("echo 1 > /sys/class/gpio/export")`) that name them. Like every rule here this pairs names with
//! strings and proves no call passes the string.

use std::borrow::Cow;

use crate::text_kinds::{hardware_path, is_path, path_tokens};
use crate::{Capability, Inputs, names};

/// Functions that run a command line or program: a command string beside one of them may be run.
const SHELL_RUNNERS: [&str; 11] = [
    "system",
    "popen",
    "execl",
    "execlp",
    "execle",
    "execv",
    "execvp",
    "execve",
    "execvpe",
    "posix_spawn",
    "posix_spawnp",
];
/// Functions that open a file by name.
const FILE_OPENERS: [&str; 5] = ["open", "open64", "openat", "fopen", "fopen64"];
/// Commands that start a shell line which drives a device or sysfs file.
const SHELL_COMMANDS: [&str; 30] = [
    "echo",
    "cat",
    "printf",
    "mount",
    "umount",
    "modprobe",
    "insmod",
    "rmmod",
    "stty",
    "devmem",
    "devmem2",
    "i2cset",
    "i2cget",
    "i2ctransfer",
    "chmod",
    "chown",
    "mknod",
    "dd",
    "sh",
    "ifconfig",
    "ip",
    "amixer",
    "hwclock",
    "fw_setenv",
    "fw_printenv",
    "setserial",
    "gpioset",
    "gpioget",
    "udevadm",
    "flash_erase",
];
/// Evidence strings listed per capability; the rest are counted.
const MAX_LISTED: usize = 8;

/// Whether `text` reads as a shell command line: a known command word first, an output redirection into a path
/// (`> /sys/...`, `>>/dev/...`), or a pipe between two words. A `<port>` placeholder in a usage message is none.
fn shell_command(text: &str) -> bool {
    let Some(first) = text.split_whitespace().next() else { return false };
    if first == text.trim() {
        return false;
    }
    let command = first.rsplit('/').next().unwrap_or(first);
    let redirection =
        text.match_indices('>').any(|(at, _)| text[at + 1..].trim_start_matches('>').trim_start().starts_with('/'));
    let pipe = text.match_indices(" | ").any(|(at, _)| {
        let before = text[..at].trim_end().chars().last();
        let after = text[at + 3..].trim_start().chars().next();
        before.is_some_and(|character| character.is_ascii_alphanumeric() || "\"'/".contains(character))
            && after.is_some_and(|character| character.is_ascii_alphabetic())
    });
    SHELL_COMMANDS.contains(&command) || redirection || pipe
}

/// The names among `patterns` the binary imports or links, as evidence.
fn named(inputs: &Inputs, patterns: &[&str]) -> Vec<String> {
    let mut evidence = Vec::new();
    for pattern in patterns {
        if let Some((kind, _)) = inputs
            .names
            .iter()
            .zip(&inputs.stems)
            .find(|(_, stem)| names::stem_matches(pattern, stem))
            .map(|(found, _)| found)
        {
            evidence.push(format!("{kind}:{pattern}"));
        }
    }
    evidence
}

fn capability(
    id: &'static str,
    name: &'static str,
    mut evidence: Vec<String>,
    kind: &str,
    texts: Vec<&str>,
) -> Capability {
    let total = texts.len();
    evidence.extend(texts.into_iter().take(MAX_LISTED).map(|text| format!("{kind}:{text}")));
    if total > MAX_LISTED {
        evidence.push(format!("more:{} more {kind} strings", total - MAX_LISTED));
    }
    Capability { id: Cow::Borrowed(id), name: Cow::Borrowed(name), category: Cow::Borrowed("hardware"), evidence }
}

/// `device-shell-control`: shell command strings naming device or sysfs paths beside a command runner;
/// `device-files`: device-node or sysfs path strings beside a file opener.
pub(crate) fn detect(inputs: &Inputs) -> Vec<Capability> {
    let mut found = Vec::new();
    let runners = named(inputs, &SHELL_RUNNERS);
    if !runners.is_empty() {
        let commands: Vec<&str> = inputs
            .strings
            .iter()
            .map(String::as_str)
            .filter(|text| shell_command(text) && path_tokens(text).any(hardware_path))
            .collect();
        if !commands.is_empty() {
            found.push(capability(
                "device-shell-control",
                "Device or sysfs control through shell commands",
                runners,
                "shell",
                commands,
            ));
        }
    }
    let openers = named(inputs, &FILE_OPENERS);
    if !openers.is_empty() {
        let paths: Vec<&str> =
            inputs.strings.iter().map(String::as_str).filter(|text| is_path(text) && hardware_path(text)).collect();
        if !paths.is_empty() {
            found.push(capability("device-files", "Device node or sysfs file access", openers, "string", paths));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use crate::detect;

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn shell_commands_naming_sysfs_or_devices_beside_system_are_device_control() {
        let strings = owned(&[
            "echo 17 > /sys/class/gpio/export",
            "cat /dev/null",
            "stty -F /dev/ttyS1 115200",
            "cannot open /dev/ttyS1",
            "usage: tool <port> (e.g. /dev/ttyS1)",
            "/sys/fs/cgroup/memory",
            "/dev/log",
            "/sys/class/gpio/gpio17/value",
            "/dev/null",
        ]);
        let found = detect(&owned(&["system", "fopen"]), &strings);
        let shell = found.iter().find(|cap| cap.id == "device-shell-control").expect("shell control");
        assert_eq!(
            shell.evidence,
            ["import:system", "shell:echo 17 > /sys/class/gpio/export", "shell:stty -F /dev/ttyS1 115200"]
        );
        assert_eq!(shell.category, "hardware");
        let files = found.iter().find(|cap| cap.id == "device-files").expect("device files");
        assert_eq!(files.evidence, ["import:fopen", "string:/sys/class/gpio/gpio17/value"]);
    }

    #[test]
    fn without_a_runner_or_opener_nothing_is_reported() {
        let strings = owned(&["echo 1 > /sys/class/gpio/export", "/dev/ttyS1"]);
        let found = detect(&owned(&["printf"]), &strings);
        assert!(found.iter().all(|cap| cap.category != "hardware"), "{found:?}");
    }

    #[test]
    fn long_evidence_lists_are_counted() {
        let strings: Vec<String> = (0..12).map(|index| format!("echo {index} > /sys/class/gpio/export")).collect();
        let found = detect(&owned(&["popen"]), &strings);
        let shell = found.iter().find(|cap| cap.id == "device-shell-control").unwrap();
        assert_eq!(shell.evidence.len(), 1 + 8 + 1);
        assert_eq!(shell.evidence.last().unwrap(), "more:4 more shell strings");
    }
}
