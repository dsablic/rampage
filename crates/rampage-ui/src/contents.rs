//! The page for a file that is no executable: the files of a filesystem image or archive, an Android package's
//! summary, the ways it opens as raw firmware, what it embeds, and a map of its bytes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::{CollapsingHeader, RichText, Sense, TextEdit, Ui};
use rampage_api::{
    FileLayoutReport, FileLayoutRequest, FirmwareOpening, FsEntry, FsEntryKind, FsTree, MemberPath, Project,
    RawProjectRequest, Session,
};
use rampage_loaders::ImageAt;
use serde_json::{Value, json};

use crate::carve::{self, Carve};
use crate::tabs::mono;
use crate::theme;
use crate::workspace::{Filter, Job, matches, text};

/// Names shown in one directory, and paths a filter shows.
const NAMES: usize = 500;
/// Rows of each list of the byte map.
const ROWS: usize = 24;

/// What the page asks the application to do.
pub enum Action {
    /// Open the executable at a file offset.
    Image(ImageAt),
    /// Open a file taken out of the image.
    Member(PathBuf),
    /// Show the file opened as raw firmware.
    Raw(Arc<Project>),
    /// Leave this page for the file or image it came from.
    Back,
}

/// The form for a processor the file itself does not name.
#[derive(Default)]
struct RawForm {
    profile: String,
    base: String,
    offset: String,
    length: String,
    entry: String,
    vector_table: bool,
}

pub struct Contents {
    pub path: PathBuf,
    /// The nested images that lead to the one shown.
    inner: Vec<String>,
    pub name: String,
    /// Why the file does not open as an executable.
    pub reason: String,
    pub carve: Carve,
    tree: Job<Option<FsTree>>,
    android: Job<Option<Value>>,
    firmware: Job<Vec<FirmwareOpening>>,
    layout: Job<FileLayoutReport>,
    filter: Filter,
    /// The file being taken out of the image, and its path there.
    member: Job<PathBuf>,
    member_name: String,
    raw: RawForm,
    /// The file being opened as raw firmware.
    project: Job<Arc<Project>>,
    pub error: Option<String>,
    /// The file or image this one was opened from.
    pub parent: Option<Box<Contents>>,
}

impl Contents {
    /// The page for `path`, which `carve` was started for and which did not open for `reason`.
    pub fn new(path: PathBuf, reason: String, carve: Carve, ctx: &egui::Context, blocking: bool) -> Self {
        let name = path.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let mut page = Self::empty(path, Vec::new(), name, carve);
        page.reason = reason;
        let path = page.path.clone();
        page.tree.start(blocking, ctx, move || FsTree::read(&path, None, &[]));
        let path = page.path.clone();
        page.android.start(blocking, ctx, move || rampage_api::android_summary(&path));
        let path = page.path.clone();
        page.firmware.start(blocking, ctx, move || Ok(rampage_api::firmware_openings(&path)));
        page
    }

    fn empty(path: PathBuf, inner: Vec<String>, name: String, carve: Carve) -> Self {
        Self {
            path,
            inner,
            name,
            reason: String::new(),
            carve,
            tree: Job::Idle,
            android: Job::Idle,
            firmware: Job::Idle,
            layout: Job::Idle,
            filter: Filter::default(),
            member: Job::Idle,
            member_name: String::new(),
            raw: RawForm::default(),
            project: Job::Idle,
            error: None,
            parent: None,
        }
    }

    fn poll(&mut self) {
        self.tree.poll();
        self.android.poll();
        self.firmware.poll();
        self.layout.poll();
        self.member.poll();
        self.project.poll();
        self.carve.job.poll();
    }

    /// Shows the image `step` of this one as a page of its own, which leads back here.
    fn descend(&mut self, step: &str, ctx: &egui::Context, blocking: bool) {
        let mut inner = self.inner.clone();
        inner.push(step.to_owned());
        let offset = self.tree.ready().and_then(Option::as_ref).map(|tree| tree.offset);
        let carve = Carve::idle(self.path.clone());
        let mut page = Self::empty(self.path.clone(), inner.clone(), step.to_owned(), carve);
        let path = self.path.clone();
        page.tree.start(blocking, ctx, move || FsTree::read(&path, offset, &inner));
        let parent = std::mem::replace(self, page);
        self.parent = Some(Box::new(parent));
    }

    /// Takes the file `member` out of the image, to open it.
    fn take_out(&mut self, member: &str, ctx: &egui::Context, blocking: bool) {
        self.error = None;
        self.member_name = member.to_owned();
        let member = MemberPath::new(&self.path, &self.inner, member);
        self.member.start(blocking, ctx, move || rampage_api::stage_member(&member?).map(|(path, _)| path));
    }

    /// Whether the file has contents of a kind this page lists, so that its bytes matter less.
    fn understood(&self) -> bool {
        self.tree.ready().is_some_and(Option::is_some) || self.android.ready().is_some_and(Option::is_some)
    }
}

/// The choices of one frame, applied after the page is drawn.
#[derive(Default)]
struct Chosen {
    action: Option<Action>,
    member: Option<String>,
    inner: Option<String>,
    raw: Option<RawProjectRequest>,
}

pub fn show(ui: &mut Ui, page: &mut Contents, session: &Session, blocking: bool) -> Option<Action> {
    page.poll();
    let mut chosen = Chosen::default();
    ui.horizontal(|ui| {
        if let Some(parent) = &page.parent
            && ui.button(format!("Back to {}", parent.name)).clicked()
        {
            chosen.action = Some(Action::Back);
        }
        ui.label(RichText::new(&page.name).strong().size(17.0));
    });
    if !page.reason.is_empty() {
        note(ui, format!("Not an executable: {}", page.reason));
    }
    if let Some(error) = &page.error {
        warning(ui, error);
    }
    if page.member.is_running() {
        waiting(ui, &format!("Reading {}", page.member_name));
    }
    match std::mem::replace(&mut page.member, Job::Idle) {
        Job::Done(Ok(path)) => {
            chosen.action = Some(Action::Member(path));
        }
        Job::Done(Err(error)) => page.error = Some(error),
        unfinished => page.member = unfinished,
    }
    if page.project.is_running() {
        waiting(ui, "Opening the firmware");
    }
    match std::mem::replace(&mut page.project, Job::Idle) {
        Job::Done(Ok(project)) => chosen.action = Some(Action::Raw(project)),
        Job::Done(Err(error)) => page.error = Some(error),
        unfinished => page.project = unfinished,
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        android(ui, page, &mut chosen);
        tree(ui, page, &mut chosen);
        if page.inner.is_empty() {
            // What is there comes before what it could be read as.
            let embeds = page.carve.job.ready().is_some_and(|carving| !carving.candidates.is_empty());
            if embeds {
                embedded(ui, page, &mut chosen);
            }
            firmware(ui, page, &mut chosen);
            if !embeds {
                embedded(ui, page, &mut chosen);
            }
            layout(ui, page, blocking);
        }
    });
    if chosen.member.is_some() || chosen.raw.is_some() {
        // The result is picked up by the next frame.
        ui.ctx().request_repaint();
    }
    if let Some(member) = chosen.member {
        page.take_out(&member, ui.ctx(), blocking);
    }
    if let Some(step) = chosen.inner {
        page.descend(&step, ui.ctx(), blocking);
    }
    if let Some(request) = chosen.raw {
        page.error = None;
        let (session, path) = (session.unloaded_copy(), page.path.clone());
        page.project.start(blocking, ui.ctx(), move || session.open_raw(&path, &request).map_err(text));
    }
    chosen.action
}

fn heading(ui: &mut Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong().size(15.0));
}

fn note(ui: &mut Ui, message: impl Into<String>) -> egui::Response {
    ui.label(RichText::new(message).color(theme::DIM))
}

fn warning(ui: &mut Ui, message: impl Into<String>) {
    ui.label(RichText::new(message).color(theme::WARNING));
}

fn waiting(ui: &mut Ui, message: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        note(ui, message);
    });
}

fn android(ui: &mut Ui, page: &Contents, chosen: &mut Chosen) {
    if let Some(error) = page.android.error() {
        heading(ui, "Android package");
        warning(ui, error);
    }
    let Some(Some(summary)) = page.android.ready() else { return };
    let words = |value: &Value| match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let rows = |key: &str| summary[key].as_array().map(Vec::as_slice).unwrap_or_default();
    heading(ui, if summary["kind"] == "apk" { "Android package" } else { "Dalvik bytecode" });
    let sdk = &summary["sdk"];
    egui::Grid::new("contents-android").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
        for (name, value) in [
            ("Package", words(&summary["package"])),
            ("Version", format!("{} ({})", words(&summary["version_name"]), words(&summary["version_code"]))),
            ("SDK", format!("runs on API {} and later, built for {}", words(&sdk["min"]), words(&sdk["target"]))),
            ("Classes", words(&summary["totals"]["classes"])),
        ] {
            let known = name == "Classes" || !summary["package"].is_null();
            if known && !value.is_empty() {
                note(ui, name);
                ui.label(value);
                ui.end_row();
            }
        }
    });
    if let Some(error) = summary["manifest_error"].as_str() {
        warning(ui, format!("The manifest could not be read: {error}"));
    }
    if !rows("permissions").is_empty() {
        CollapsingHeader::new(format!("Permissions {}", summary["permissions_total"])).default_open(true).show(
            ui,
            |ui| {
                for permission in rows("permissions") {
                    ui.horizontal_wrapped(|ui| {
                        let name = words(&permission["name"]);
                        let short = name.strip_prefix("android.permission.").unwrap_or(&name);
                        let level = words(&permission["base_level"]);
                        let color = if level == "dangerous" { theme::WARNING } else { theme::TEXT };
                        ui.label(RichText::new(short).color(color)).on_hover_text(&name);
                        note(ui, level);
                    });
                }
            },
        );
    }
    let components = summary["page"]["items"].as_array().map(Vec::as_slice).unwrap_or_default();
    if !components.is_empty() {
        CollapsingHeader::new(format!("Components {}", summary["components_total"])).default_open(true).show(
            ui,
            |ui| {
                for component in components {
                    ui.horizontal_wrapped(|ui| {
                        note(ui, words(&component["kind"]));
                        ui.label(words(&component["name"]));
                        if component["exported"] == true {
                            ui.label(RichText::new("exported").color(theme::WARNING))
                                .on_hover_text("Other apps can start it");
                        }
                        if component["start_at_boot"] == true {
                            ui.label(RichText::new("starts at boot").color(theme::WARNING));
                        }
                    });
                }
                if summary["page"]["next_offset"].is_u64() {
                    note(ui, format!("{} are shown", components.len()));
                }
            },
        );
    }
    if !rows("native_libs").is_empty() {
        CollapsingHeader::new(format!("Native libraries {}", summary["native_libs_total"])).default_open(true).show(
            ui,
            |ui| {
                for library in rows("native_libs") {
                    let Some(path) = library["path"].as_str() else { continue };
                    ui.horizontal(|ui| {
                        if ui.button("Open").clicked() {
                            chosen.member = Some(path.to_owned());
                        }
                        ui.label(RichText::new(path).monospace());
                        note(ui, format!("{} bytes", words(&library["size"])));
                    });
                }
            },
        );
    }
}

fn tree(ui: &mut Ui, page: &mut Contents, chosen: &mut Chosen) {
    if let Some(error) = page.tree.error() {
        heading(ui, "Files");
        warning(ui, error);
        return;
    }
    let Some(found) = page.tree.ready() else {
        waiting(ui, "Looking for a filesystem or archive");
        return;
    };
    let Some(tree) = found else { return };
    heading(ui, "Files");
    let layers: Vec<String> =
        tree.layers.iter().map(|layer| rampage_api::label(&layer.format).replace('_', " ")).collect();
    let at = if tree.offset == 0 { String::new() } else { format!(" at {:#x}", tree.offset) };
    note(ui, format!("{} entries in {}{at}", tree.entries().len(), layers.join(", then ")));
    ui.add(TextEdit::singleline(&mut page.filter.text).hint_text("Filter paths").desired_width(420.0));
    if page.filter.text.trim().is_empty() {
        directory(ui, tree, "", chosen);
        return;
    }
    let entries = tree.entries();
    let shown = page.filter.shown(entries.len(), |index, needle| matches(&entries[index].0, needle.trim()));
    for &index in shown.iter().take(NAMES) {
        let (path, entry) = &entries[index];
        leaf(ui, path, path, entry, chosen);
    }
    if shown.len() > NAMES {
        warning(ui, format!("{} more paths match", shown.len() - NAMES));
    }
}

/// The names in one directory. Only an open directory's names are looked up, so the depth and size of the image cost
/// nothing until a person goes there.
fn directory(ui: &mut Ui, tree: &FsTree, path: &str, chosen: &mut Chosen) {
    let (children, more) = tree.children(path, NAMES);
    // One directory alone is no choice to make.
    let open = path.is_empty() && children.len() == 1;
    for child in children {
        let is_directory = child.directory || child.entry.is_some_and(|entry| entry.kind == FsEntryKind::Dir);
        if is_directory {
            CollapsingHeader::new(format!("{}/", child.name))
                .id_salt(("contents", child.path))
                .default_open(open)
                .show(ui, |ui| directory(ui, tree, child.path, chosen));
        } else if let Some(entry) = child.entry {
            leaf(ui, child.name, child.path, entry, chosen);
        }
    }
    if more {
        warning(ui, format!("Only the first {NAMES} names are shown; filter the paths to find another"));
    }
}

fn leaf(ui: &mut Ui, shown: &str, path: &str, entry: &FsEntry, chosen: &mut Chosen) {
    ui.horizontal(|ui| {
        match entry.kind {
            FsEntryKind::Image => {
                if ui.link(mono(shown, theme::LINK)).on_hover_text("List this image").clicked() {
                    chosen.inner = Some(path.to_owned());
                }
            }
            FsEntryKind::File | FsEntryKind::Symlink => {
                if ui.link(mono(shown, theme::LINK)).on_hover_text("Open this file").clicked() {
                    chosen.member = Some(path.to_owned());
                }
            }
            _ => _ = ui.label(mono(shown, theme::TEXT)),
        }
        match (&entry.link, entry.kind) {
            (Some(link), _) => _ = note(ui, format!("-> {link}")),
            (None, FsEntryKind::File | FsEntryKind::Image) => _ = note(ui, format!("{} bytes", entry.size)),
            (None, kind) => _ = note(ui, rampage_api::label(&kind).replace('_', " ")),
        }
        if entry.mode & 0o6000 != 0 {
            let name = if entry.mode & 0o4000 != 0 { "setuid" } else { "setgid" };
            ui.label(RichText::new(name).color(theme::WARNING)).on_hover_text(format!("mode {:o}", entry.mode));
        }
        if let Some(said) = &entry.note {
            note(ui, said);
        }
    });
}

fn firmware(ui: &mut Ui, page: &mut Contents, chosen: &mut Chosen) {
    let openings = page.firmware.ready().map(Vec::as_slice).unwrap_or_default();
    // Archives and packages are no processor's memory.
    if openings.is_empty() && page.understood() {
        return;
    }
    heading(ui, "Open as firmware");
    if page.firmware.is_running() {
        waiting(ui, "Looking for boot images and vector tables");
    }
    for opening in openings {
        ui.horizontal_wrapped(|ui| {
            if ui.button(&opening.title).clicked() {
                match serde_json::from_value(opening.selector.clone()) {
                    Ok(request) => chosen.raw = Some(request),
                    Err(error) => page.error = Some(error.to_string()),
                }
            }
            note(ui, &opening.reason);
        });
    }
    let title = if openings.is_empty() { "Choose the processor and address" } else { "Another processor or address" };
    CollapsingHeader::new(title).default_open(page.firmware.ready().is_some_and(Vec::is_empty)).show(ui, |ui| {
        let form = &mut page.raw;
        egui::ComboBox::from_id_salt("contents-profile")
            .selected_text(if form.profile.is_empty() { "Processor" } else { form.profile.as_str() })
            .width(300.0)
            .show_ui(ui, |ui| {
                for profile in rampage_api::raw_profile_names() {
                    // The aliases follow the name in parentheses.
                    let name = profile.split(" (").next().unwrap_or(&profile).to_owned();
                    ui.selectable_value(&mut form.profile, name, profile);
                }
            });
        egui::Grid::new("contents-raw").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
            for (name, value, hint) in [
                ("Address of the first byte", &mut form.base, "0x08000000"),
                ("Offset in the file", &mut form.offset, "0"),
                ("Bytes", &mut form.length, "to the end of the file"),
                ("Entry address", &mut form.entry, "none"),
            ] {
                let label = note(ui, name).id;
                let edit = TextEdit::singleline(value).hint_text(hint).font(egui::TextStyle::Monospace);
                ui.add(edit.desired_width(200.0)).labelled_by(label);
                ui.end_row();
            }
        });
        ui.checkbox(&mut form.vector_table, "An ARM vector table is at that address");
        if ui.button("Open firmware").clicked() {
            match form.request() {
                Ok(request) => chosen.raw = Some(request),
                Err(error) => page.error = Some(error),
            }
        }
    });
}

impl RawForm {
    fn request(&self) -> Result<RawProjectRequest, String> {
        if self.profile.is_empty() {
            return Err("Choose the processor first".to_owned());
        }
        let mut selector = json!({"profile": self.profile});
        for (key, name, value) in [
            ("base_address", "address of the first byte", &self.base),
            ("offset", "offset in the file", &self.offset),
            ("length", "number of bytes", &self.length),
            ("entry", "entry address", &self.entry),
        ] {
            let value = value.trim();
            if !value.is_empty() {
                let parsed = rampage_api::parse_file_offset(value);
                selector[key] = json!(parsed.map_err(|error| format!("{name} {value:?}: {error}"))?);
            }
        }
        if self.base.trim().is_empty() {
            return Err("Give the address of the first byte".to_owned());
        }
        if self.vector_table {
            selector["vector_table"] = json!(true);
        }
        serde_json::from_value(selector).map_err(|error| error.to_string())
    }
}

fn embedded(ui: &mut Ui, page: &mut Contents, chosen: &mut Chosen) {
    let any = page.carve.job.ready().is_some_and(|carving| carving.candidates.iter().any(|c| c.offset != 0));
    let title = "Embedded executables and containers";
    if !page.understood() {
        heading(ui, title);
    } else if !any {
        return;
    }
    let mut list = |ui: &mut Ui| {
        if let Some(image) = carve::contents(ui, &mut page.carve, None) {
            chosen.action = Some(Action::Image(image));
        }
    };
    if page.tree.ready().is_some_and(Option::is_some) {
        CollapsingHeader::new(title).show(ui, list);
    } else {
        list(ui);
    }
}

fn layout(ui: &mut Ui, page: &mut Contents, blocking: bool) {
    // A map of an archive's bytes says little, so it waits to be asked for.
    let known = page.tree.ready().is_some() && page.android.ready().is_some();
    if !known {
        return;
    }
    let understood = page.understood();
    ui.add_space(8.0);
    CollapsingHeader::new(RichText::new("Bytes").strong().size(15.0)).default_open(!understood).show(ui, |ui| {
        if matches!(page.layout, Job::Idle) {
            let path = page.path.clone();
            page.layout.start(blocking, ui.ctx(), move || measure(&path));
        }
        if let Some(error) = page.layout.error() {
            warning(ui, error);
        }
        if page.layout.is_running() {
            waiting(ui, "Measuring");
        }
        if let Some(report) = page.layout.ready() {
            byte_map(ui, report);
        }
    });
}

/// The most bars of the byte map.
const BLOCKS: usize = 512;

/// The layout with the smallest blocks that fit the whole range in one map.
fn measure(path: &Path) -> Result<FileLayoutReport, String> {
    use rampage_api::file_layout::{MAX_LAYOUT_BYTES, MIN_BLOCK_SIZE};
    let size = std::fs::metadata(path).map_err(|error| error.to_string())?.len().min(MAX_LAYOUT_BYTES);
    let block = size.div_ceil(BLOCKS as u64).next_power_of_two().max(MIN_BLOCK_SIZE);
    let request =
        FileLayoutRequest { block_size: Some(block), block_limit: Some(BLOCKS), ..FileLayoutRequest::default() };
    rampage_api::file_layout(path, &request).map_err(text)
}

fn byte_map(ui: &mut Ui, report: &FileLayoutReport) {
    let summary = &report.summary;
    note(
        ui,
        format!(
            "{} bytes: {} in use, {} erased (0xff), {} zero, {} of one other byte; {} strings",
            report.source_length,
            summary.occupied_bytes,
            summary.fill_ff_bytes,
            summary.fill_zero_bytes,
            summary.fill_other_bytes,
            summary.strings
        ),
    );
    if let Some(rest) = &report.continuation
        && rest.truncated.contains(&"range")
    {
        warning(ui, format!("Only the first {} of {} bytes are shown", report.source_length, report.source_size));
    }
    map(ui, report);
    ui.horizontal_wrapped(|ui| {
        for (color, meaning) in [
            (theme::BAND_FUNCTION, "data or code, higher bars are denser"),
            (theme::WARNING, "compressed or encrypted"),
            (theme::COMMENT, "text"),
            (theme::BAND_DATA, "padding"),
        ] {
            ui.label(RichText::new("■").color(color));
            note(ui, meaning);
        }
    });
    if !report.hints.is_empty() {
        ui.add_space(6.0);
        ui.label(RichText::new("Hints").strong());
        note(ui, "Patterns that suggest a structure; none is proof.");
    }
    for hint in &report.hints {
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(format!("{:#x}", hint.offset), theme::ADDRESS));
            ui.label(hint.kind.replace('_', " ")).on_hover_text(hint.evidence.join("\n"));
        });
    }
    if !report.string_clusters.is_empty() {
        ui.add_space(6.0);
        ui.label(RichText::new("Text").strong());
    }
    for cluster in report.string_clusters.iter().take(ROWS) {
        ui.horizontal(|ui| {
            ui.label(mono(format!("{:#x}", cluster.offset), theme::ADDRESS));
            note(ui, format!("{} strings", cluster.strings));
            let previews: Vec<&str> = cluster.previews.iter().map(|preview| preview.text.as_str()).collect();
            ui.add(egui::Label::new(mono(previews.join("  "), theme::TEXT)).truncate());
        });
    }
}

/// A bar for each block, as high as its entropy, in the colour of what fills most of it.
fn map(ui: &mut Ui, report: &FileLayoutReport) {
    use rampage_api::file_layout::RegionKind;
    let blocks = &report.entropy.blocks;
    let width = ui.available_width().min(1000.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 72.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 3.0, theme::BACKGROUND);
    if blocks.is_empty() {
        return;
    }
    let size = report.entropy.block_size;
    let bar = rect.width() / blocks.len() as f32;
    let overlap =
        |start: u64, offset: u64, length: u64| (offset + length).min(start + size).saturating_sub(offset.max(start));
    for (index, &bits) in blocks.iter().enumerate() {
        let start = report.source_offset + index as u64 * size;
        let fill: u64 = (report.regions.iter())
            .filter(|region| region.kind != RegionKind::Occupied)
            .map(|region| overlap(start, region.offset, region.length))
            .sum();
        let strings: u64 =
            report.string_clusters.iter().map(|cluster| overlap(start, cluster.offset, cluster.length)).sum();
        let color = if fill * 2 > size {
            theme::BAND_DATA
        } else if bits >= report.parameters.high_entropy_threshold {
            theme::WARNING
        } else if strings * 2 > size {
            theme::COMMENT
        } else {
            theme::BAND_FUNCTION
        };
        // Padding has no entropy, but it is there.
        let height = rect.height() * (bits as f32 / 8.0).clamp(0.06, 1.0);
        let left = rect.left() + index as f32 * bar;
        let gap = if bar > 3.0 { 0.5 } else { 0.0 };
        let top = egui::pos2(left + gap, rect.bottom() - height);
        let bar = egui::Rect::from_min_max(top, egui::pos2(left + bar - gap, rect.bottom()));
        painter.rect_filled(bar, 0.0, color);
    }
    if let Some(pointer) = response.hover_pos() {
        let index = (((pointer.x - rect.left()) / bar) as usize).min(blocks.len() - 1);
        let start = report.source_offset + index as u64 * size;
        response.on_hover_text(format!("{start:#x}: {:.2} bits per byte", blocks[index]));
    }
}

#[cfg(test)]
mod tests {
    use super::RawForm;

    #[test]
    fn the_firmware_form_gives_a_request_or_says_what_is_missing() {
        let mut form = RawForm::default();
        assert_eq!(form.request().unwrap_err(), "Choose the processor first");
        form.profile = "cortex-m".to_owned();
        assert_eq!(form.request().unwrap_err(), "Give the address of the first byte");
        (form.base, form.length) = ("0x8000000".to_owned(), "lots".to_owned());
        assert!(form.request().unwrap_err().starts_with("number of bytes \"lots\""));
        (form.length, form.vector_table) = (" 0x800 ".to_owned(), true);
        let request = form.request().unwrap();
        assert_eq!(request.base_address.map(|base| base.0), Some(0x800_0000));
        assert_eq!(request.length.map(|length| length.0), Some(0x800));
        assert!(request.vector_table.is_some() && request.entry.is_none() && request.offset.is_none());
    }
}
