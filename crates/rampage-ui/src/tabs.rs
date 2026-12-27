//! The dockable panels.

use egui::{Color32, RichText, Sense, TextEdit, Ui, WidgetText};
use egui_extras::{Column, TableBuilder};

use crate::workspace::{Filter, Workspace, matches};
use crate::{graph, listing, theme};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Functions,
    Strings,
    Imports,
    Exports,
    Disassembly,
    Graph,
    Pseudocode,
    Xrefs,
    Assistant,
    Assessment,
    Findings,
}

pub struct Viewer<'a> {
    pub workspace: &'a mut Workspace,
}

impl egui_dock::TabViewer for Viewer<'_> {
    type Tab = Tab;

    fn id(&mut self, tab: &mut Tab) -> egui::Id {
        egui::Id::new(*tab as u8)
    }

    fn title(&mut self, tab: &mut Tab) -> WidgetText {
        let workspace = &*self.workspace;
        let count = |n: usize| format!(" {n}");
        let title = match tab {
            Tab::Functions => {
                format!("Functions{}", workspace.functions.ready().map_or(String::new(), |f| count(f.len())))
            }
            Tab::Strings => format!("Strings{}", workspace.strings.ready().map_or(String::new(), |s| count(s.len()))),
            Tab::Imports => format!("Imports{}", count(workspace.imports.len())),
            Tab::Exports => format!("Exports{}", count(workspace.exports.len())),
            Tab::Disassembly => match &workspace.listing {
                Some(Ok(listing)) if !listing.function.name.is_empty() => {
                    format!("Disassembly - {}", listing.function.name)
                }
                None if workspace.analysis_ready() => format!("Hex - {:#x}", workspace.cursor),
                _ => "Disassembly".to_owned(),
            },
            Tab::Graph => "Graph".to_owned(),
            Tab::Pseudocode => "Pseudocode".to_owned(),
            Tab::Xrefs => "Xrefs".to_owned(),
            Tab::Assistant => "Assistant".to_owned(),
            Tab::Assessment => "Assessment".to_owned(),
            Tab::Findings => {
                let total = workspace.findings.counts().map_or(0, |counts| counts.iter().sum());
                format!("Findings{}", if total == 0 { String::new() } else { count(total) })
            }
        };
        title.into()
    }

    fn ui(&mut self, ui: &mut Ui, tab: &mut Tab) {
        if self.workspace.analysis_deferred()
            && matches!(tab, Tab::Functions | Tab::Strings | Tab::Graph | Tab::Xrefs | Tab::Assessment)
        {
            ui.label("Global analysis not started.");
            if ui.button("Start global analysis").clicked() {
                self.workspace.start_analysis(ui.ctx());
            }
            return;
        }
        match tab {
            Tab::Functions => functions(ui, self.workspace),
            Tab::Strings => strings(ui, self.workspace),
            Tab::Imports => imports(ui, self.workspace),
            Tab::Exports => exports(ui, self.workspace),
            Tab::Disassembly => listing::show(ui, self.workspace),
            Tab::Graph => {
                self.workspace.graph_shown_pass = Some(ui.ctx().cumulative_pass_nr());
                graph::show(ui, self.workspace);
            }
            Tab::Pseudocode => pseudocode(ui, self.workspace),
            Tab::Xrefs => xrefs(ui, self.workspace),
            Tab::Assistant => {
                if crate::assistant::show(ui, &mut self.workspace.assistant) {
                    let project = std::sync::Arc::clone(&self.workspace.project);
                    self.workspace.assistant.ask(&project, ui.ctx());
                }
            }
            Tab::Assessment => crate::assessment::show(ui, self.workspace),
            Tab::Findings => crate::findings::show(ui, self.workspace),
        }
    }

    fn is_closeable(&self, _tab: &Tab) -> bool {
        false
    }
}

fn pseudocode(ui: &mut Ui, workspace: &mut Workspace) {
    let mut open_entry = false;
    ui.interact(ui.available_rect_before_wrap(), ui.id().with("exact-entry-menu"), Sense::click()).context_menu(|ui| {
        if ui.button("Exact entry at current cursor...").clicked() {
            open_entry = true;
            ui.close();
        }
    });
    if open_entry {
        workspace.show_entry_decompilation();
    }
    if workspace.analysis_deferred() {
        if ui.button("Exact entry at current cursor...").clicked() {
            workspace.show_entry_decompilation();
        }
        ui.label("Global analysis not started. Exact-entry decompilation runs only from its explicit Run button.");
        if ui.button("Start global analysis").clicked() {
            workspace.start_analysis(ui.ctx());
        }
        return;
    }
    workspace.want_pseudocode(ui.ctx());
    if let Some(error) = workspace.pseudocode.error() {
        ui.label(error);
        return;
    }
    let Some(result) = workspace.pseudocode.ready() else {
        ui.spinner();
        return;
    };
    ui.label(&result.language_id);
    if result.recovery_status != rampage_api::RecoveryStatus::NoReportedIssues {
        ui.colored_label(Color32::YELLOW, result.recovery_status.label());
        if let Some(diagnostics) = &result.structure.diagnostics {
            ui.collapsing("Recovery diagnostics", |ui| {
                ui.label(format!(
                    "Bad data: {}; unimplemented: {}; unresolved calls: {}; indirect jumps: {}; partial tables: {}",
                    diagnostics.bad_data,
                    diagnostics.unimplemented,
                    diagnostics.unresolved_calls,
                    diagnostics.unresolved_indirect_jumps,
                    diagnostics.partial_jump_tables
                ));
                for warning in &diagnostics.warnings {
                    ui.label(&warning.message);
                }
            });
        }
    }
    let mut target = None;
    egui::ScrollArea::both().show(ui, |ui| {
        let mut job = egui::text::LayoutJob::default();
        let mut offset = 0;
        let mut links = Vec::new();
        for token in &result.tokens {
            let Some((start, end)) = token.span else { continue };
            if start < offset
                || end < start
                || end > result.code.len()
                || !result.code.is_char_boundary(start)
                || !result.code.is_char_boundary(end)
            {
                continue;
            }
            if result.code[start..end] != token.text {
                continue;
            }
            job.append(
                &result.code[offset..start],
                0.0,
                egui::TextFormat { font_id: egui::FontId::monospace(13.0), color: theme::TEXT, ..Default::default() },
            );
            job.append(
                &result.code[start..end],
                0.0,
                egui::TextFormat {
                    font_id: egui::FontId::monospace(13.0),
                    color: if token.address.is_some() { theme::ADDRESS } else { theme::TEXT },
                    ..Default::default()
                },
            );
            if let Some(address) = token.address {
                links.push((start..end, address));
            }
            offset = end;
        }
        job.append(
            &result.code[offset..],
            0.0,
            egui::TextFormat { font_id: egui::FontId::monospace(13.0), color: theme::TEXT, ..Default::default() },
        );
        let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
        let (rect, response) = ui.allocate_exact_size(galley.size(), Sense::click());
        ui.painter().galley(rect.min, galley.clone(), theme::TEXT);
        if response.clicked()
            && let Some(pointer) = response.interact_pointer_pos()
        {
            let pointer = pointer - rect.min;
            let offsets: Vec<_> = result.code.char_indices().map(|(offset, _)| offset).collect();
            let mut ordinal = 0;
            for row in &galley.rows {
                for glyph in &row.glyphs {
                    let left = row.pos.x + glyph.pos.x;
                    let bounds = egui::Rect::from_min_max(
                        egui::pos2(left, row.pos.y),
                        egui::pos2(left + glyph.advance_width, row.pos.y + row.size.y),
                    );
                    if bounds.contains(egui::pos2(pointer.x, pointer.y)) {
                        let byte = offsets.get(ordinal).copied().unwrap_or(result.code.len());
                        target = links.iter().find(|(range, _)| range.contains(&byte)).map(|(_, address)| *address);
                    }
                    ordinal += 1;
                }
                if row.ends_with_newline {
                    ordinal += 1;
                }
            }
        }
        ui.separator();
        ui.label("Address-linked tokens");
        ui.horizontal_wrapped(|ui| {
            for token in &result.tokens {
                if let Some(address) = token.address
                    && ui.link(&token.text).on_hover_text(format!("{address:#x} ({})", token.kind)).clicked()
                {
                    target = Some(address);
                }
            }
        });
    });
    if let Some(address) = target {
        workspace.goto(address);
    }
}

fn filter_box(ui: &mut Ui, filter: &mut Filter, hint: &str) {
    ui.add(TextEdit::singleline(&mut filter.text).hint_text(hint).desired_width(f32::INFINITY));
    ui.add_space(2.0);
}

pub(crate) fn status(ui: &mut Ui, message: &str) {
    ui.centered_and_justified(|ui| ui.label(RichText::new(message).color(theme::DIM)));
}

pub(crate) fn mono(text: impl Into<String>, color: Color32) -> RichText {
    RichText::new(text).color(color).monospace()
}

fn address(address: u64) -> RichText {
    mono(format!("{address:x}"), theme::ADDRESS)
}

pub(crate) fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// One table row: its cells, whether it is the current item, and where clicking it goes.
struct Row {
    cells: Vec<RichText>,
    selected: bool,
    target: Option<u64>,
}

/// A striped, clickable table of `count` rows built on demand by `row_at`, so only visible rows are formatted.
/// Column `wide` takes the remaining width. Returns the target of the clicked row.
fn table(
    ui: &mut Ui,
    header: &[&str],
    columns: usize,
    wide: usize,
    count: usize,
    mut row_at: impl FnMut(usize) -> Row,
) -> Option<u64> {
    let height = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
    let mut builder = TableBuilder::new(ui).striped(true).sense(Sense::click());
    for index in 0..columns {
        builder = builder.column(if index == wide { Column::remainder().clip(true) } else { Column::auto() });
    }
    let mut chosen = None;
    let body = |body: egui_extras::TableBody| {
        body.rows(height, count, |mut row| {
            let Row { cells, selected, target } = row_at(row.index());
            row.set_selected(selected);
            for (index, cell) in cells.into_iter().enumerate() {
                // The wide column cuts long text short; the others size to fit theirs.
                let label = egui::Label::new(cell);
                let label = if index == wide { label.truncate() } else { label.extend() };
                row.col(|ui| {
                    ui.add(label);
                });
            }
            if row.response().clicked() {
                chosen = target;
            }
        });
    };
    if header.is_empty() {
        builder.body(body);
    } else {
        builder
            .header(height, |mut row| {
                for title in header {
                    row.col(|ui| {
                        ui.label(RichText::new(*title).color(theme::DIM));
                    });
                }
            })
            .body(body);
    }
    chosen
}

fn functions(ui: &mut Ui, workspace: &mut Workspace) {
    filter_box(ui, &mut workspace.function_filter, "Filter functions");
    let Some(all) = workspace.functions.ready() else {
        status(ui, workspace.functions.error().unwrap_or("Analyzing..."));
        return;
    };
    let current = workspace.listing_address();
    let shown = workspace.function_filter.shown(all.len(), |index, needle| matches(&all[index].name, needle));
    let chosen = table(ui, &["Name", "Address", "Size"], 3, 0, shown.len(), |index| {
        let function = &all[shown[index]];
        Row {
            cells: vec![
                RichText::new(&function.name).monospace(),
                address(function.address),
                mono(function.size.to_string(), theme::DIM),
            ],
            selected: Some(function.address) == current,
            target: Some(function.address),
        }
    });
    if let Some(address) = chosen {
        workspace.goto(address);
    }
}

fn strings(ui: &mut Ui, workspace: &mut Workspace) {
    workspace.want_strings(ui.ctx());
    filter_box(ui, &mut workspace.string_filter, "Filter strings");
    let Some(all) = workspace.strings.ready() else {
        status(ui, workspace.strings.error().unwrap_or("Scanning strings..."));
        return;
    };
    let shown = workspace.string_filter.shown(all.len(), |index, needle| matches(&all[index].text, needle));
    let chosen = table(ui, &[], 2, 1, shown.len(), |index| {
        let string = &all[shown[index]];
        Row {
            cells: vec![address(string.address), mono(&string.text, theme::COMMENT)],
            selected: false,
            target: Some(string.address),
        }
    });
    // Strings are data: going there shows their bytes and who references them.
    if let Some(address) = chosen {
        workspace.goto(address);
    }
}

fn imports(ui: &mut Ui, workspace: &mut Workspace) {
    filter_box(ui, &mut workspace.import_filter, "Filter imports");
    let all = &workspace.imports;
    let shown = workspace.import_filter.shown(all.len(), |index, needle| {
        let import = &all[index];
        matches(&import.name, needle) || import.library.as_deref().is_some_and(|library| matches(library, needle))
    });
    let chosen = table(ui, &[], 2, 0, shown.len(), |index| {
        let import = &all[shown[index]];
        Row {
            cells: vec![
                RichText::new(&import.name).monospace(),
                RichText::new(import.library.as_deref().unwrap_or("")).color(theme::DIM),
            ],
            selected: false,
            target: import.slot,
        }
    });
    if let Some(slot) = chosen {
        workspace.goto(slot);
    }
}

fn exports(ui: &mut Ui, workspace: &mut Workspace) {
    filter_box(ui, &mut workspace.export_filter, "Filter exports");
    let all = &workspace.exports;
    let shown = workspace.export_filter.shown(all.len(), |index, needle| matches(&all[index].name, needle));
    let chosen = table(ui, &[], 2, 0, shown.len(), |index| {
        let export = &all[shown[index]];
        Row {
            cells: vec![RichText::new(&export.name).monospace(), address(export.address)],
            selected: false,
            target: Some(export.address),
        }
    });
    if let Some(address) = chosen {
        workspace.goto(address);
    }
}

fn xrefs(ui: &mut Ui, workspace: &mut Workspace) {
    let Some(panel) = &workspace.xrefs else {
        status(ui, "Analyzing...");
        return;
    };
    ui.label(RichText::new(format!("References to {}", panel.target)).color(theme::DIM));
    let rows = match &panel.rows {
        Ok(rows) if rows.is_empty() => return status(ui, "No references"),
        Ok(rows) => rows,
        Err(error) => {
            ui.colored_label(theme::WARNING, error);
            return;
        }
    };
    let chosen = table(ui, &[], 3, 2, rows.len(), |index| {
        let xref = &rows[index];
        Row {
            cells: vec![
                mono(xref.kind.as_str(), theme::BRANCH),
                address(xref.from),
                RichText::new(xref.from_function.as_deref().unwrap_or("?")).monospace(),
            ],
            selected: false,
            target: Some(xref.from),
        }
    });
    if let Some(address) = chosen {
        workspace.goto(address);
    }
}
