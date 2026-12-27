//! Compacting an annotation log: its superseded edits move to a history file, and the log keeps each annotation's
//! current value.
//!
//! Readers open only so many bytes, lines and edits, so a log that only ever grew would one day take no more edits.
//! A write that would pass a limit compacts the log first ([`Annotations::make_room`]), holding the log's lock like
//! every write. The new log is a plain log of ordinary edits, which every rampage reads. It takes the old one's place
//! in one rename, and other processes notice that as they notice any replaced log: they read it from its start.
//!
//! The log keeps, in the order they were made, the last edit of each annotation that still has a value, and the image
//! each was made on; the highest ledger id ever used, so that no id is handed out twice; and what a later build wrote
//! in fields this one does not know. A log with lines of an unknown kind is left alone, as they may matter to the
//! build that wrote them.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::*;

/// A log's compacted contents, checked to replay to the same annotations, and what it replaces.
pub(super) struct Compacted {
    bytes: Vec<u8>,
    /// The log as a reader of `bytes` has it, but for the file's identity.
    log: Log,
    /// What the file held, to keep as history.
    old: Vec<u8>,
    /// The file `old` was read from, to notice a writer that ignores the lock.
    stamp: CheckedLogStamp,
}

/// An annotation's last edit: its place among the edits, the identity line it was made under, and its log line.
struct Kept {
    order: usize,
    identity: Option<usize>,
    line: serde_json::Map<String, serde_json::Value>,
}

/// Where a log's superseded edits go: `<log>.history`.
pub(super) fn history_path(log: &Path) -> PathBuf {
    let mut path = log.as_os_str().to_owned();
    path.push(".history");
    PathBuf::from(path)
}

fn whole_lines(bytes: &[u8]) -> Vec<(usize, &[u8])> {
    let mut start = 0;
    let line = |line: &[u8]| {
        start += line.len();
        start - line.len()
    };
    let starts: Vec<usize> = bytes.split_inclusive(|&byte| byte == b'\n').map(line).collect();
    starts.into_iter().zip(bytes.split_inclusive(|&byte| byte == b'\n')).collect()
}

/// The annotations `edits` leave, whatever a checked reader would say of their number.
fn replayed<'a>(edits: impl IntoIterator<Item = &'a Edit>) -> Annotations {
    let mut annotations = Annotations::default();
    for edit in edits {
        annotations.apply(edit);
    }
    annotations
}

/// The lines `old` needs to replay to the same annotations, and those annotations.
fn compacted_lines(old: &[u8]) -> Result<(Vec<u8>, Annotations), String> {
    let lines = whole_lines(old);
    let (events, _) = log_events(&lines, old.len(), false)?;
    let object = |line: usize| -> Result<serde_json::Map<String, serde_json::Value>, String> {
        serde_json::from_slice(lines[line].1).map_err(|error| error.to_string())
    };
    let mut identities: Vec<String> = Vec::new();
    let mut kept: BTreeMap<(String, u64), Kept> = BTreeMap::new();
    let mut edits = Vec::new();
    for event in events {
        match event {
            LogEvent::Image(image) => identities.push(image),
            LogEvent::Edit(edit, line) => {
                let mut line = object(line)?;
                line.remove("batch");
                line.insert("previous".to_owned(), serde_json::Value::Null);
                let field = line.get("field").and_then(|field| field.as_str()).unwrap_or_default().to_owned();
                let key = (field, edit.address);
                // A ledger id stays used, and what a removal means in an unknown field is not known, so both keep it.
                if edit.value.is_none() && !matches!(edit.field, Field::Finding | Field::Unknown) {
                    kept.remove(&key);
                } else {
                    kept.insert(key, Kept { order: edits.len(), identity: identities.len().checked_sub(1), line });
                }
                edits.push(edit);
            }
            LogEvent::Skipped(line) => {
                let known = object(line).is_ok_and(|line| line.contains_key("batch"));
                if !known && !lines[line].1.trim_ascii().is_empty() {
                    return Err("it has lines of a kind this rampage does not know".to_owned());
                }
            }
        }
    }
    let state = replayed(&edits);
    kept.retain(|(field, id), kept| {
        field != "finding" || kept.line.get("value").is_some_and(|value| !value.is_null()) || *id == state.finding_high
    });
    // A name two addresses hold resolves to the one that took it last, or once that is renamed to the lowest, so the
    // resolved one must come last again.
    for (index, (name, _)) in state.name_owners.iter().filter(|(_, owners)| owners.len() > 1).enumerate() {
        if let Some(owner) = state.addresses.get(name).and_then(|&address| kept.get_mut(&("name".to_owned(), address)))
        {
            owner.order = edits.len() + index;
        }
    }
    let mut rows: Vec<Kept> = kept.into_values().collect();
    rows.sort_unstable_by_key(|kept| kept.order);
    let mut bytes = Vec::new();
    let mut current = None;
    for kept in rows {
        // The first identity line stands for the edits before it, too.
        let image = identities.get(kept.identity.unwrap_or(0));
        if let Some(image) = image.filter(|&image| current != Some(image)) {
            push_line(&mut bytes, &ImageLine::new(image))?;
            current = Some(image);
        }
        push_line(&mut bytes, &kept.line)?;
    }
    Ok((bytes, state))
}

fn push_line(bytes: &mut Vec<u8>, line: &impl Serialize) -> Result<(), String> {
    serde_json::to_writer(&mut *bytes, line).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(())
}

impl Log {
    /// This log's compacted contents. Reads the whole file, wherever the cursor is; nothing is written.
    pub(super) fn compacted(&self) -> Result<Compacted, String> {
        let error = |error: std::io::Error| format!("{}: {error}", self.path.display());
        let mut file = if cfg!(unix) { checked_log_file(&self.path) } else { File::open(&self.path) }.map_err(error)?;
        let stamp = checked_log_stamp(&file.metadata().map_err(error)?);
        let old = read_bounded_log(&mut file)?;
        if old.last().is_some_and(|&byte| byte != b'\n') {
            return Err("its last line is unterminated".to_owned());
        }
        let fresh = || Log { path: self.path.clone(), image: self.image.clone(), ..Log::default() };
        // Read as any reader does first, so that a log no reader takes is not rewritten.
        read_log_bytes(&mut fresh(), &old, false)?;
        let (bytes, state) = compacted_lines(&old)?;
        let mut log = fresh();
        let edits = read_log_bytes(&mut log, &bytes, false)?;
        let again = replayed(&edits);
        if log.read != bytes.len() as u64
            || !again.values_equal(&state)
            || again.addresses != state.addresses
            || again.finding_high != state.finding_high
        {
            return Err("its compacted form would not hold the same annotations".to_owned());
        }
        Ok(Compacted { bytes, log, old, stamp })
    }
}

impl Compacted {
    /// Whether a checked reader takes the compacted log with `extra` after it.
    pub(super) fn check(&self, log: &Log, extra: &[Edit]) -> Result<(), String> {
        checked_outer_preflight(&self.bytes)?;
        let mut full = Log { path: log.path.clone(), image: log.image.clone(), ..Log::default() };
        let edits = read_log_bytes(&mut full, &self.bytes, true)?;
        checked_replay(full, edits.iter().chain(extra))
    }

    /// Adds the old log to the history file, then puts the compacted one in its place. Call it holding the log's
    /// lock. Returns the log as read to its end.
    pub(super) fn install(self, log: &Log) -> Result<Log, String> {
        let failed = |problem: String| {
            format!("the annotation log {} is full and could not be compacted: {problem}", log.path.display())
        };
        let error = |error: std::io::Error| failed(error.to_string());
        let path = std::path::absolute(&log.path).map_err(error)?;
        let target = crate::output_file::check_output("the annotation log", &path, true, |_| true).map_err(failed)?;
        let history = history_path(&log.path);
        let mut file = checked_log_append(&history).map_err(error)?;
        if !file.metadata().map_err(error)?.is_file() {
            return Err(failed(format!("{} is not a regular file", history.display())));
        }
        file.write_all(&self.old).map_err(error)?;
        file.sync_all().map_err(error)?;
        if checked_log_stamp(&std::fs::symlink_metadata(&log.path).map_err(error)?) != self.stamp {
            return Err(failed("another program changed it meanwhile; try again".to_owned()));
        }
        crate::output_file::write_atomically(&target, &self.bytes).map_err(failed)?;
        let identity = file_identity(&std::fs::symlink_metadata(&log.path).map_err(error)?);
        Ok(Log { identity, ..self.log })
    }
}

impl Annotations {
    /// Makes sure that `edits`, logged as the lines `encode` gives, leave the log within `eighths` of every limit its
    /// readers enforce, compacting it first if they would not. Says how the log would pass a limit when compacting
    /// does not help; nothing is written then. Call it holding the log's lock, after refreshing.
    pub(super) fn make_room(
        &mut self,
        edits: &[Edit],
        checked: bool,
        eighths: usize,
        encode: impl Fn(&Log) -> Result<Vec<u8>, String>,
    ) -> Result<Option<String>, String> {
        let Some(log) = &self.log else { return Ok(None) };
        let (_, total) = log.projected(log.file_len()?, &encode(log)?, edits)?;
        let introduces = edits.iter().any(|edit| self.introduces_checked_state(edit.field, edit.value.as_deref()));
        let problem = if let Some(problem) = past_limit(&total, checked || total.checked, eighths) {
            problem
        } else if total.checked && !self.checked_client() && !introduces && self.overfills_a_checked_reader(edits) {
            "holding more annotations than a checked reader takes".to_owned()
        } else {
            return Ok(None);
        };
        let refused = |why: &str| Ok(Some(format!("{problem}, and compacting it does not help: {why}")));
        let compacted = match log.compacted() {
            Ok(compacted) => compacted,
            Err(why) => return refused(&why),
        };
        let (_, total) = compacted.log.projected(compacted.bytes.len() as u64, &encode(&compacted.log)?, edits)?;
        if let Some(still) = past_limit(&total, checked || total.checked, eighths - COMPACT_GAIN_EIGHTHS) {
            return refused(&format!("its current annotations alone would leave it {still}"));
        }
        if introduces && compacted.check(log, edits).is_err() {
            return refused("a checked reader would not take its current annotations either");
        }
        if total.checked && !self.checked_client() && !introduces && self.overfills_a_checked_reader(edits) {
            return refused("its current annotations are too many for a checked reader");
        }
        let installed = compacted.install(log)?;
        self.log = Some(installed);
        Ok(None)
    }

    /// [`Self::make_room`] for an ordinary write, which may fill the log.
    pub(super) fn ensure_room(
        &mut self,
        edits: &[Edit],
        encode: impl Fn(&Log) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let checked = self.checked_client() || edits.iter().any(replays_checked);
        match self.make_room(edits, checked, 8, encode)? {
            None => Ok(()),
            Some(problem) => Err(format!(
                "this edit would leave the annotation log {problem}. Its existing edits are untouched, and nothing was \
                 changed"
            )),
        }
    }

    /// Whether the annotations `edits` leave are more than a checked reader takes. A log that once held checked state
    /// is read checked, even by a session that no longer counts its annotations against that limit.
    fn overfills_a_checked_reader(&self, edits: &[Edit]) -> bool {
        let mut candidate = Self { log: self.log.clone(), ..self.snapshot() };
        for edit in edits {
            candidate.apply(edit);
        }
        candidate.preflight_checked().is_err()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log in a directory of its own, removed with it.
    struct Files(PathBuf);

    impl Files {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir().join(format!("rampage-compact-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }

        fn log(&self) -> PathBuf {
            self.0.join("image.rampage")
        }

        fn write(&self, lines: impl IntoIterator<Item = String>) {
            std::fs::write(self.log(), lines.into_iter().map(|line| line + "\n").collect::<String>()).unwrap();
        }

        fn lines(&self) -> Vec<String> {
            std::fs::read_to_string(self.log()).unwrap().lines().map(str::to_owned).collect()
        }

        fn open(&self) -> Annotations {
            Annotations::open(self.log()).unwrap()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn line(field: &str, address: u64, value: Option<&str>) -> String {
        serde_json::json!({"field": field, "address": format!("{address:#x}"), "value": value, "previous": null})
            .to_string()
    }

    fn compact(files: &Files) -> Result<Log, String> {
        let log = Log { path: files.log(), ..Log::default() };
        log.compacted()?.install(&log)
    }

    /// Renaming one function over and over fills a log; the edit that would not fit compacts it and is made.
    #[test]
    fn a_full_log_is_compacted_and_takes_the_edit() {
        let files = Files::new("full");
        files.write((0..CHECKED_RECORDS as u64).map(|count| line("name", 0x10, Some(&format!("name{count}")))));
        let old = std::fs::read(files.log()).unwrap();
        let mut other = files.open();
        let mut annotations = files.open();
        annotations.set(Field::Comment, 0x20, Some("kept".into())).unwrap();
        let last = format!("name{}", CHECKED_RECORDS - 1);
        assert_eq!(files.lines().len(), 2);
        assert_eq!(std::fs::read(history_path(&files.log())).unwrap(), old);
        // The process that already had the log open reads the new one, and both go on editing.
        assert!(other.refresh().unwrap());
        assert_eq!((other.name(0x10), other.comment(0x20)), (Some(last.as_str()), Some("kept")));
        other.set(Field::Name, 0x30, Some("theirs".into())).unwrap();
        annotations.refresh().unwrap();
        assert_eq!(annotations.name(0x30), Some("theirs"));
        // This session's undo still works after its log was replaced.
        annotations.undo().unwrap();
        assert_eq!((files.open().name(0x10), files.open().comment(0x20)), (Some(last.as_str()), None));
    }

    /// Undo goes back over edits that compacting dropped from the log.
    #[test]
    fn undo_reaches_edits_older_than_the_compacting() {
        let files = Files::new("undo");
        let mut annotations = files.open();
        annotations.set(Field::Name, 0x10, Some("first".into())).unwrap();
        annotations.set(Field::Name, 0x10, Some("second".into())).unwrap();
        compact(&files).unwrap();
        assert_eq!(files.lines(), [line("name", 0x10, Some("second"))]);
        annotations.undo().unwrap();
        assert_eq!(files.open().name(0x10), Some("first"));
        annotations.undo().unwrap();
        assert_eq!(files.open().name(0x10), None);
    }

    /// Two compactions append to one history file, which then holds every edit ever made.
    #[test]
    fn history_keeps_every_replaced_log() {
        let files = Files::new("history");
        let mut expected = Vec::new();
        for round in 0..2 {
            let mut annotations = files.open();
            annotations.set(Field::Comment, 1, Some(format!("a{round}"))).unwrap();
            annotations.set(Field::Comment, 1, Some(format!("b{round}"))).unwrap();
            expected.extend(std::fs::read(files.log()).unwrap());
            compact(&files).unwrap();
        }
        assert_eq!(std::fs::read(history_path(&files.log())).unwrap(), expected);
        assert_eq!(files.open().comment(1), Some("b1"));
    }

    #[test]
    fn edits_stay_with_the_image_they_were_made_on() {
        let files = Files::new("images");
        let identity = |byte: char| format!(r#"{{"image":"{}","format":1}}"#, byte.to_string().repeat(64));
        files.write([
            line("name", 0x10, Some("before_any")),
            identity('a'),
            line("name", 0x20, Some("replaced")),
            identity('b'),
            line("name", 0x20, Some("on_b")),
            line("name", 0x30, Some("removed")),
            line("name", 0x30, None),
        ]);
        let open = |byte: u8| Annotations::open_for_image(files.log(), Some([byte; 32])).unwrap().warnings();
        let before = (open(0xaa), open(0xbb), open(0xcc));
        assert!(before.0.len() == 1 && before.1.len() == 1 && before.2.len() == 1, "{before:?}");
        compact(&files).unwrap();
        let on_a = [identity('a'), line("name", 0x10, Some("before_any"))];
        let on_b = [identity('b'), line("name", 0x20, Some("on_b"))];
        assert_eq!(files.lines(), [on_a, on_b].concat());
        assert_eq!((open(0xaa), open(0xbb), open(0xcc)), before);
    }

    /// Ledger ids are never handed out twice, so the highest one stays known after its entry was undone.
    #[test]
    fn a_used_ledger_id_stays_used() {
        let files = Files::new("ledger");
        files.write([
            line("finding", 1, Some("one")),
            line("finding", 2, Some("two")),
            line("finding", 3, Some("three")),
            line("finding", 2, None),
            line("finding", 3, None),
        ]);
        let next = files.open().next_finding_id();
        assert_eq!(next, Some(4));
        compact(&files).unwrap();
        assert_eq!(files.lines(), [line("finding", 1, Some("one")), line("finding", 3, None)]);
        assert_eq!((files.open().next_finding_id(), files.open().findings().len()), (next, 1));
    }

    /// What a later build wrote in a field this one does not know, or beside one it does, stays for that build.
    #[test]
    fn a_later_builds_fields_are_kept() {
        let files = Files::new("later");
        let extra = r#"{"address":"0x10","by":"someone","field":"name","previous":null,"value":"n"}"#.to_owned();
        files.write([
            line("later", 0x10, Some("old")),
            line("other", 0x10, Some("own")),
            line("later", 0x10, Some("new")),
            line("later", 0x20, Some("gone")),
            line("later", 0x20, None),
            extra.clone(),
        ]);
        compact(&files).unwrap();
        assert_eq!(
            files.lines(),
            [line("other", 0x10, Some("own")), line("later", 0x10, Some("new")), line("later", 0x20, None), extra]
        );
    }

    #[test]
    fn a_log_with_lines_of_an_unknown_kind_is_left_alone() {
        let files = Files::new("unknown");
        files.write([line("name", 0x10, Some("n")), r#"{"bookmark":"0x20"}"#.to_owned()]);
        let before = std::fs::read(files.log()).unwrap();
        let error = compact(&files).map(|_| ()).unwrap_err();
        assert!(error.contains("a kind this rampage does not know"), "{error}");
        assert_eq!(std::fs::read(files.log()).unwrap(), before);
        assert!(!history_path(&files.log()).exists());
    }

    /// Batches lose their headers but not their edits; one cut short was never applied, and goes.
    #[test]
    fn whole_batches_are_kept_and_cut_short_ones_dropped() {
        let files = Files::new("batches");
        let member = |address: u64, batch: &str| {
            line("comment", address, Some(batch)).replacen('{', &format!(r#"{{"batch":"{batch}","#), 1)
        };
        files.write([
            r#"{"batch":"whole","edits":2}"#.to_owned(),
            member(1, "whole"),
            member(2, "whole"),
            r#"{"batch":"cut","edits":3}"#.to_owned(),
            member(3, "cut"),
            line("comment", 4, Some("alone")),
        ]);
        let before = files.open().comments().clone();
        assert_eq!(before.len(), 3);
        compact(&files).unwrap();
        assert_eq!(files.lines().len(), 3);
        assert_eq!(*files.open().comments(), before);
    }

    /// A name at two addresses resolves to the same one after compacting.
    #[test]
    fn a_name_at_two_addresses_resolves_as_before() {
        for lines in [
            vec![(0x30, Some("twice")), (0x10, Some("twice"))],
            vec![(0x10, Some("twice")), (0x20, Some("twice")), (0x30, Some("twice")), (0x30, None)],
            vec![(0x20, Some("twice")), (0x10, Some("twice")), (0x20, Some("twice"))],
        ] {
            let files = Files::new("twice");
            files.write(lines.into_iter().map(|(address, name)| line("name", address, name)));
            let before = files.open().address_of("twice");
            compact(&files).unwrap();
            assert_eq!(files.open().address_of("twice"), before);
        }
    }

    /// A peripheral removed from a log that was replaced is gone for the processes that had it open, too.
    #[test]
    fn a_replaced_log_takes_its_peripherals_along() {
        let files = Files::new("peripherals");
        files.write([line("peripheral", 0x4000_0000, Some("{}"))]);
        let mut annotations = files.open();
        assert_eq!(annotations.peripherals().len(), 1);
        std::fs::remove_file(files.log()).unwrap();
        files.write([line("comment", 1, Some("a comment that makes the new log longer than the old one was"))]);
        annotations.refresh().unwrap();
        assert!(annotations.peripherals().is_empty());
    }

    /// File systems reuse a deleted file's number, so a replaced log can look like the same file having grown.
    #[test]
    fn a_log_replaced_under_the_same_file_number_is_read_from_its_start() {
        let files = Files::new("same-number");
        files.write([line("comment", 1, Some("old"))]);
        let mut annotations = files.open();
        // Writing over the file keeps its number.
        files.write([line("comment", 2, Some("new")), line("comment", 3, Some("new"))]);
        annotations.refresh().unwrap();
        assert_eq!(annotations.comments().keys().copied().collect::<Vec<_>>(), [2, 3]);
    }

    /// Data types, patches and the like make every later open a checked one. Once they are cleared, a session no
    /// longer counts its own annotations against a checked reader's budget, but a new reader of the log still does.
    #[test]
    fn a_log_that_once_held_checked_state_still_opens_after_many_names() {
        let files = Files::new("cleared");
        let value = encode_data_type(&DataTypeAnnotation {
            type_name: Some("uint32_t".into()),
            count: 1,
            byte_length: 4,
            encoding: None,
        })
        .unwrap();
        // Each name counts four records: the name, its place in two indexes, and its owner there.
        let names = CHECKED_RECORDS as u64 / 4 - 8;
        files.write(
            [line("datatype", 0x9000, Some(&value)), line("datatype", 0x9000, None)]
                .into_iter()
                .chain((0..names).map(|address| line("name", address, Some(&format!("f{address}"))))),
        );
        let mut annotations = files.open();
        for address in names..names + 16 {
            annotations.set(Field::Name, address, Some(format!("f{address}"))).unwrap();
        }
        assert_eq!(files.open().names().len() as u64, names + 16);
        assert!(!log_load(&files.log()).unwrap().checked);
    }

    /// The first patch or data type needs a log that a checked reader opens from its start. Superseded edits must not
    /// stand in its way.
    #[test]
    fn superseded_edits_do_not_block_the_first_checked_one() {
        let files = Files::new("first-checked");
        files.write((0..CHECKED_RECORDS as u64 / 2 + 8).map(|count| line("comment", 1, Some(&format!("c{count}")))));
        let value = encode_data_type(&DataTypeAnnotation {
            type_name: Some("uint32_t".into()),
            count: 1,
            byte_length: 4,
            encoding: None,
        })
        .unwrap();
        let mut annotations = files.open();
        annotations.set(Field::DataType, 0x9000, Some(value)).unwrap();
        let reopened = Annotations::open_checked(files.log()).unwrap();
        assert_eq!((reopened.data_types().len(), reopened.comments().len()), (1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn a_compacted_log_and_its_history_keep_the_logs_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let files = Files::new("mode");
        files.write([line("comment", 1, Some("old")), line("comment", 1, Some("new"))]);
        std::fs::set_permissions(files.log(), std::fs::Permissions::from_mode(0o600)).unwrap();
        compact(&files).unwrap();
        for path in [files.log(), history_path(&files.log())] {
            assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// Two processes that rename at once near a full log lose nothing.
    #[test]
    fn writers_racing_over_a_full_log_lose_no_edit() {
        let files = Files::new("race");
        files.write((0..CHECKED_RECORDS as u64 - 20).map(|count| line("comment", 1, Some(&format!("c{count}")))));
        std::thread::scope(|scope| {
            for writer in 0..4u64 {
                let files = &files;
                scope.spawn(move || {
                    let mut annotations = files.open();
                    for edit in 0..15 {
                        let address = 0x1000 * (writer + 1) + edit;
                        annotations.set(Field::Comment, address, Some("mine".into())).unwrap();
                    }
                });
            }
        });
        assert_eq!(files.open().comments().len(), 1 + 4 * 15);
        assert!(history_path(&files.log()).exists());
    }
}
