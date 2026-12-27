//! The Findings tab: what agents and people recorded in the ledger as established, unknown or still open, each with
//! the tool calls behind it. It only reads the ledger; `record_finding` writes it.

use std::sync::Arc;

use egui::{RichText, TextEdit, Ui};
use rampage_api::{LedgerEntry, LedgerKind, LedgerQuery, LedgerStatus, MAX_LEDGER_PAGE, Project, label};

use crate::tabs::{mono, status};
use crate::theme;
use crate::workspace::{Job, Workspace, text};

/// Entries shown at once; the filters reach the rest.
const SHOWN: usize = 300;

/// The kinds in reading order, with the heading of each.
const KINDS: [(LedgerKind, &str); 3] =
    [(LedgerKind::Finding, "Established"), (LedgerKind::Unknown, "Unknown"), (LedgerKind::Question, "Questions")];

/// The whole ledger, and what of it is shown.
pub struct Findings {
    entries: Job<Loaded>,
    /// The annotations the entries were read from; a change by anyone renews the workspace's.
    epoch: Option<Arc<()>>,
    kind: Option<LedgerKind>,
    settled: bool,
    filter: String,
}

struct Loaded {
    warnings: Vec<String>,
    entries: Vec<LedgerEntry>,
}

impl Default for Findings {
    fn default() -> Self {
        Self { entries: Job::Idle, epoch: None, kind: None, settled: true, filter: String::new() }
    }
}

impl Findings {
    pub(crate) fn poll(&mut self) {
        self.entries.poll();
    }

    /// Reads the ledger when it is not read yet or changed since.
    pub(crate) fn want(&mut self, project: &Arc<Project>, epoch: &Arc<()>, blocking: bool, ctx: &egui::Context) {
        if self.epoch.as_ref().is_some_and(|read| Arc::ptr_eq(read, epoch)) {
            return;
        }
        self.epoch = Some(Arc::clone(epoch));
        let project = Arc::clone(project);
        self.entries.start(blocking, ctx, move || load(&project));
    }

    /// How many entries of each kind are not rejected, once read.
    pub(crate) fn counts(&self) -> Option<[usize; KINDS.len()]> {
        let entries = &self.entries.ready()?.entries;
        Some(KINDS.map(|(kind, _)| {
            entries.iter().filter(|entry| entry.kind == kind && entry.status != LedgerStatus::Rejected).count()
        }))
    }
}

fn load(project: &Project) -> Result<Loaded, String> {
    let mut entries = Vec::new();
    loop {
        let query = LedgerQuery { offset: Some(entries.len()), limit: Some(MAX_LEDGER_PAGE), ..LedgerQuery::default() };
        let page = project.list_findings(&query).map_err(text)?;
        entries.extend(page.findings);
        if page.next_offset.is_none() || page.returned == 0 {
            return Ok(Loaded { warnings: page.warnings, entries });
        }
    }
}

pub(crate) fn show(ui: &mut Ui, workspace: &mut Workspace) {
    let mut page = std::mem::take(&mut workspace.findings);
    page.want(&workspace.project, &workspace.annotations_epoch, workspace.blocking(), ui.ctx());
    let target = contents(ui, &workspace.project, &mut page);
    workspace.findings = page;
    if let Some(address) = target {
        workspace.goto(address);
    }
}

fn contents(ui: &mut Ui, project: &Project, page: &mut Findings) -> Option<u64> {
    if let Some(error) = page.entries.error() {
        ui.label(RichText::new(error).color(theme::WARNING));
        return None;
    }
    let Some(loaded) = page.entries.ready() else {
        ui.spinner();
        return None;
    };
    for warning in &loaded.warnings {
        ui.label(RichText::new(warning).color(theme::WARNING));
    }
    if loaded.entries.is_empty() {
        status(ui, "Nothing recorded. An agent records what it establishes with record_finding.");
        return None;
    }
    ui.horizontal(|ui| {
        ui.selectable_value(&mut page.kind, None, format!("All {}", loaded.entries.len()));
        for (kind, title) in KINDS {
            let count = loaded.entries.iter().filter(|entry| entry.kind == kind).count();
            ui.selectable_value(&mut page.kind, Some(kind), format!("{title} {count}"));
        }
        ui.checkbox(&mut page.settled, "Resolved and rejected");
    });
    ui.add(TextEdit::singleline(&mut page.filter).hint_text("Filter findings").desired_width(f32::INFINITY));
    ui.add_space(4.0);

    let needle = page.filter.trim().to_lowercase();
    let shown: Vec<&LedgerEntry> = loaded
        .entries
        .iter()
        .filter(|entry| page.kind.is_none_or(|kind| kind == entry.kind))
        .filter(|entry| page.settled || entry.status == LedgerStatus::Open)
        .filter(|entry| needle.is_empty() || mentions(entry, &needle))
        .collect();
    if shown.is_empty() {
        status(ui, "No entry matches the filters");
        return None;
    }
    let mut target = None;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let mut left = SHOWN;
        for (kind, title) in KINDS {
            let mut rows: Vec<&LedgerEntry> = shown.iter().copied().filter(|entry| entry.kind == kind).collect();
            // What still stands before what is settled, and the newest first.
            rows.sort_by_key(|entry| (entry.status != LedgerStatus::Open, std::cmp::Reverse(entry.id)));
            rows.truncate(left);
            left -= rows.len();
            if rows.is_empty() {
                continue;
            }
            ui.add_space(6.0);
            ui.label(RichText::new(title).strong().size(15.0));
            for entry in rows {
                row(ui, project, entry, &mut target);
            }
        }
        if shown.len() > SHOWN {
            let more = format!("{} more entries match; narrow the filter to see them", shown.len() - SHOWN);
            ui.label(RichText::new(more).color(theme::WARNING));
        }
    });
    target
}

/// Whether anything shown of `entry` contains `needle`, which is in lower case.
fn mentions(entry: &LedgerEntry, needle: &str) -> bool {
    let holds = |text: &str| text.to_lowercase().contains(needle);
    holds(&entry.text)
        || entry.resolution.as_deref().is_some_and(holds)
        || entry.function_name.as_deref().is_some_and(holds)
        || entry.address.is_some_and(|address| holds(&format!("{address:#x}")))
        || entry.evidence.iter().any(|evidence| holds(&evidence.tool) || holds(&evidence.detail))
}

fn row(ui: &mut Ui, project: &Project, entry: &LedgerEntry, target: &mut Option<u64>) {
    let dim = |text: String| RichText::new(text).color(theme::DIM);
    ui.horizontal_wrapped(|ui| {
        ui.label(mono(format!("#{}", entry.id), theme::FAINT));
        match entry.status {
            LedgerStatus::Open => {}
            LedgerStatus::Resolved => _ = ui.label(dim("resolved".to_owned())),
            LedgerStatus::Rejected => _ = ui.label(RichText::new("rejected").color(theme::WARNING)),
        }
        if let Some(confidence) = &entry.confidence {
            ui.label(dim(format!("{} confidence", label(confidence))));
        }
        if let Some(function) = entry.function {
            let name = entry.function_name.clone().unwrap_or_else(|| format!("{function:#x}"));
            if ui.link(mono(name, theme::LINK)).on_hover_text(format!("{function:#x}")).clicked() {
                *target = Some(function);
            }
        }
        if let Some(address) = entry.address.filter(|&address| entry.function != Some(address))
            && ui.link(mono(format!("{address:#x}"), theme::LINK)).clicked()
        {
            *target = Some(address);
        }
        if entry.image_changed {
            ui.label(RichText::new("recorded on another version of this file").color(theme::WARNING));
        }
    });
    ui.indent(("finding", entry.id), |ui| {
        let text = RichText::new(&entry.text);
        ui.label(if entry.status == LedgerStatus::Rejected { text.strikethrough() } else { text });
        if let Some(resolution) = &entry.resolution {
            ui.label(format!("Settled: {resolution}"));
        }
        for evidence in &entry.evidence {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.label(mono(format!("{}  ", evidence.tool), theme::DIM));
                for (part, address) in linked(&evidence.detail) {
                    let address = address.filter(|&address| project.binary.segment_containing(address).is_some());
                    let link = address.is_some_and(|_| ui.link(mono(part, theme::LINK)).clicked());
                    if link {
                        *target = address;
                    } else if address.is_none() {
                        ui.label(dim(part.to_owned()));
                    }
                }
            });
        }
    });
    ui.add_space(4.0);
}

/// `text` in parts: the hexadecimal numbers written `0x...`, with their value, and what is between them.
fn linked(text: &str) -> Vec<(&str, Option<u64>)> {
    let mut parts = Vec::new();
    let (mut rest, mut from) = (text, 0);
    while let Some(at) = rest[from..].find("0x").map(|at| at + from) {
        let digits = rest[at + 2..].bytes().take_while(u8::is_ascii_hexdigit).count();
        let end = at + 2 + digits;
        let whole = rest[..at].chars().next_back().is_none_or(|before| !before.is_alphanumeric() && before != '_')
            && rest[end..].chars().next().is_none_or(|after| !after.is_alphanumeric() && after != '_');
        let Some(value) = u64::from_str_radix(&rest[at + 2..end], 16).ok().filter(|_| whole) else {
            from = end;
            continue;
        };
        if at > 0 {
            parts.push((&rest[..at], None));
        }
        parts.push((&rest[at..end], Some(value)));
        (rest, from) = (&rest[end..], 0);
    }
    if !rest.is_empty() {
        parts.push((rest, None));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::linked;

    #[test]
    fn addresses_in_evidence_are_told_from_the_words_around_them() {
        assert_eq!(linked("call at 0x1010."), [("call at ", None), ("0x1010", Some(0x1010)), (".", None)]);
        assert_eq!(linked("0x10..0x20"), [("0x10", Some(0x10)), ("..", None), ("0x20", Some(0x20))]);
        // Part of a name, no digits, or too long to be an address.
        for plain in ["sub_0x10", "0x", "a 0xzz", "0x10h", "0x11112222333344445", "é0x1é", ""] {
            assert!(linked(plain).iter().all(|(_, address)| address.is_none()), "{plain}");
            assert_eq!(linked(plain).iter().map(|(part, _)| *part).collect::<String>(), plain);
        }
    }
}
