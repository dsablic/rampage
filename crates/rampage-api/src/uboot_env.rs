//! U-Boot's environment: NUL-separated `name=value` strings, built into the bootloader as its default environment
//! or stored on flash behind a CRC-32. Found by `bootcmd=` or `bootdelay=` and widened over the neighbouring
//! entries, it says how the board boots: what loads the kernel and whether anything checks it.

/// Environments a scan reports at most.
pub(crate) const MAX_ENV_HINTS: usize = 2;
/// Variables an environment holds at most for this scan (U-Boot's own are tens to a few hundred).
const MAX_VARS: usize = 1024;
/// Bytes of one variable, `name=value`, read at most (U-Boot's own are well under this).
const MAX_VARIABLE_BYTES: usize = 8192;
/// Characters of a value an evidence line shows.
const MAX_VALUE_CHARS: usize = 400;

pub(crate) struct Environment {
    /// File offset of the first variable.
    pub offset: u64,
    pub length: u64,
    pub vars: Vec<(String, String)>,
}

/// A variable at `bytes[start..]` up to its NUL (or the end): its name and value, when it reads as one.
fn variable(bytes: &[u8], start: usize) -> Option<(usize, &str, &str)> {
    // A variable is at most a few KiB; a longer run is no environment's.
    let window = &bytes[start..bytes.len().min(start + MAX_VARIABLE_BYTES)];
    let end = start + memchr::memchr(0, window)?;
    let text = std::str::from_utf8(&bytes[start..end]).ok()?;
    let (name, value) = text.split_once('=')?;
    let named = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-#".contains(&byte));
    let printable = value.bytes().all(|byte| (0x20..0x7f).contains(&byte) || byte == b'\t' || byte == b'\n');
    (named && printable).then_some((end, name, value))
}

/// The environments in `bytes` (which start at file offset `offset`), at most `max`. Each needle is searched once
/// per occurrence (memmem), so the scan stays linear however many bare `bootcmd=` strings the bytes hold.
pub(crate) fn scan(bytes: &[u8], offset: u64, max: usize) -> Vec<Environment> {
    let finders = [memchr::memmem::Finder::new(b"bootcmd="), memchr::memmem::Finder::new(b"bootdelay=")];
    let next = |finder: &memchr::memmem::Finder<'_>, from: usize| {
        finder.find(bytes.get(from..).unwrap_or_default()).map(|at| from + at)
    };
    let mut upcoming = [next(&finders[0], 0), next(&finders[1], 0)];
    let mut found: Vec<Environment> = Vec::new();
    let mut covered = 0;
    while found.len() < max {
        let Some((which, anchor)) =
            upcoming.iter().enumerate().filter_map(|(which, at)| at.map(|at| (which, at))).min_by_key(|&(_, at)| at)
        else {
            break;
        };
        upcoming[which] = next(&finders[which], anchor + 1);
        if anchor < covered || (anchor > 0 && bytes[anchor - 1] != 0) {
            continue;
        }
        // Back over the variables before the anchor.
        let mut start = anchor;
        while start >= 2 && bytes[start - 1] == 0 {
            let previous = memchr::memrchr(0, &bytes[..start - 1]).map_or(0, |at| at + 1);
            match variable(bytes, previous) {
                Some((end, ..)) if end == start - 1 => start = previous,
                _ => break,
            }
        }
        // Forward to the end: a NUL with no variable after it (U-Boot ends the list with a second NUL).
        let mut vars = Vec::new();
        let mut at = start;
        while vars.len() < MAX_VARS
            && at < bytes.len()
            && let Some((end, name, value)) = variable(bytes, at)
        {
            vars.push((name.to_owned(), value.to_owned()));
            at = end + 1;
        }
        covered = covered.max(at);
        if vars.len() >= 3 {
            found.push(Environment { offset: offset + start as u64, length: (at - start) as u64, vars });
        }
    }
    found
}

/// One line per fact: the environment's size, its boot variables, and what its commands do to check the kernel.
pub(crate) fn evidence(environment: &Environment) -> Vec<String> {
    let value = |name: &str| environment.vars.iter().find(|(var, _)| var == name).map(|(_, value)| value.as_str());
    let shown = |text: &str| {
        if text.chars().count() > MAX_VALUE_CHARS {
            text.chars().take(MAX_VALUE_CHARS).collect::<String>() + "..."
        } else {
            text.to_owned()
        }
    };
    let mut lines = vec![format!(
        "U-Boot environment: {} NUL-separated name=value variables over {} bytes (the default one built into the \
         bootloader, or a stored copy)",
        environment.vars.len(),
        environment.length
    )];
    for name in ["bootcmd", "bootargs", "bootdelay", "baseargs", "mmcargs", "loadimage", "fdt_file", "image"] {
        if let Some(text) = value(name) {
            lines.push(format!("{name}={}", shown(text)));
        }
    }
    let names: Vec<&str> = environment.vars.iter().map(|(name, _)| name.as_str()).collect();
    lines.push(format!("variables: {}", shown(&names.join(", "))));
    // Whole command words only (`bootm`, not `bootmenu` or `bootm_size`).
    let words: std::collections::BTreeSet<&str> = environment
        .vars
        .iter()
        .flat_map(|(_, value)| value.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .collect();
    let used: Vec<&str> =
        ["hab_auth_img", "bootm", "booti", "bootz"].into_iter().filter(|word| words.contains(word)).collect();
    let verify = value("verify");
    lines.push(if used.contains(&"hab_auth_img") {
        format!("the commands call hab_auth_img (HAB authentication of a loaded image): {}", used.join(", "))
    } else if used.is_empty() {
        "the commands name no boot command this scan knows (bootm, booti, bootz) and no hab_auth_img".to_owned()
    } else {
        format!(
            "the commands boot with {} and call no hab_auth_img; whether the boot command itself authenticates \
             (a signed FIT under `bootm`, or a build that checks inside `bootz`/`booti`) depends on the U-Boot \
             build{}",
            used.join(", "),
            verify.map_or(String::new(), |verify| format!(" (verify={verify})"))
        )
    });
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_environment_is_widened_from_its_anchor() {
        let mut bytes = b"\x7fcode\0junk".to_vec();
        bytes.push(0);
        bytes.extend_from_slice(b"baudrate=115200\0bootcmd=load mmc 0:1 ${loadaddr} zImage; bootz ${loadaddr}\0");
        bytes.extend_from_slice(b"bootdelay=0\0fdt_file=board.dtb\0\0\xff\xff");
        let found = scan(&bytes, 0x100, MAX_ENV_HINTS);
        assert_eq!(found.len(), 1);
        let names: Vec<&str> = found[0].vars.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["baudrate", "bootcmd", "bootdelay", "fdt_file"]);
        assert_eq!(found[0].offset, 0x100 + 11);
        let lines = evidence(&found[0]);
        assert!(lines.iter().any(|line| line.starts_with("bootcmd=load mmc")), "{lines:?}");
        assert!(lines.last().unwrap().contains("call no hab_auth_img"), "{lines:?}");
    }

    #[test]
    fn a_lone_string_or_too_few_variables_are_no_environment() {
        assert!(scan(b"usage: bootcmd=<cmd>\0", 0, 2).is_empty());
        assert!(scan(b"\0bootcmd=boot\0x=1\0", 0, 2).is_empty());
    }

    #[test]
    fn hab_authentication_is_named() {
        let bytes = b"\0a=1\0bootcmd=hab_auth_img ${loadaddr} ${size}; bootz\0bootdelay=1\0\0";
        let found = scan(bytes, 0, 2);
        assert!(evidence(&found[0]).last().unwrap().contains("call hab_auth_img"), "{:?}", evidence(&found[0]));
    }

    /// Review: every bare `bootcmd=` cost two passes over the rest of the range.
    #[test]
    fn many_bare_anchors_scan_in_linear_time() {
        let bytes = b"x bootcmd=".repeat(400_000);
        let started = std::time::Instant::now();
        assert!(scan(&bytes, 0, MAX_ENV_HINTS).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn command_words_are_matched_whole() {
        let bytes = b"\0a=1\0bootcmd=run bootmenu\0bootm_size=0x10\0bootdelay=1\0\0";
        let found = scan(bytes, 0, 2);
        assert!(evidence(&found[0]).last().unwrap().contains("no boot command"), "{:?}", evidence(&found[0]));
    }
}
