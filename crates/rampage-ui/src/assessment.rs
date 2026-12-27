//! The Assessment tab: what the file is, whether its code is hidden, where to start reading, what it can do, and the
//! guided reports a person asks for. Everything shown is an API result; nothing is analyzed here.

use std::path::PathBuf;
use std::sync::Arc;

use egui::{CollapsingHeader, RichText, Sense, TextEdit, Ui};
use rampage_api::{
    Capability, DetectionConfidence, DetectionKind, Finding, LockQuery, Project, ReportLimits, SignatureApplication,
    ToolDetections, Triage, WorkflowReport, label,
};
use rampage_loaders::{Details, Format};

use crate::tabs::{mono, yes_no};
use crate::theme;
use crate::workspace::{Job, Workspace, text};

/// Findings a section of a report shows; the report says how many there are.
const FINDINGS: usize = 50;
/// Library names listed before the rest are counted.
const NAMES: usize = 200;
/// Evidence lines shown under a finding; the rest are in its tooltip.
const EVIDENCE: usize = 2;

/// A guided report, run only when asked for: they cost more than the rest of the page together.
#[derive(Clone, Copy)]
struct Surface {
    title: &'static str,
    about: &'static str,
    run: fn(&Project) -> Result<WorkflowReport, rampage_api::ApiError>,
}

const SURFACES: [Surface; 5] = [
    Surface {
        title: "Network",
        about: "Hosts, URLs and the code that connects, sends and receives",
        run: |project| project.network_surface(limits()),
    },
    Surface {
        title: "Persistence",
        about: "Ways the program could start again after a restart",
        run: |project| project.persistence_surface(limits()),
    },
    Surface {
        title: "Privacy",
        about: "Personal data and device identifiers it can read, and where they could go",
        run: |project| project.privacy_surface(limits()),
    },
    Surface {
        title: "Cryptography",
        about: "Algorithms recognized by constants, imports and names, and the code using them",
        run: |project| project.find_crypto(limits()),
    },
    Surface {
        title: "Lock mechanisms",
        about: "Signature checks, device binding, debug locks and feature locks",
        run: |project| {
            let query = LockQuery { limit: FINDINGS, ..LockQuery::default() };
            project.lock_mechanisms(&query).map(|report| report.as_workflow(project))
        },
    },
];

fn limits() -> ReportLimits {
    ReportLimits::new(Some(FINDINGS))
}

/// The results behind the tab, each computed on its own so the quick ones show first.
pub struct Assessment {
    detections: Job<ToolDetections>,
    capabilities: Job<Vec<Capability>>,
    libraries: Job<SignatureApplication>,
    main: Job<WorkflowReport>,
    surfaces: [Job<WorkflowReport>; SURFACES.len()],
    /// The file the assessment is saved to, while its form is open.
    export_path: Option<String>,
    export: Job<PathBuf>,
}

impl Default for Assessment {
    fn default() -> Self {
        Self {
            detections: Job::Idle,
            capabilities: Job::Idle,
            libraries: Job::Idle,
            main: Job::Idle,
            surfaces: std::array::from_fn(|_| Job::Idle),
            export_path: None,
            export: Job::Idle,
        }
    }
}

impl Assessment {
    pub(crate) fn poll(&mut self) {
        self.detections.poll();
        self.capabilities.poll();
        self.libraries.poll();
        self.main.poll();
        self.surfaces.iter_mut().for_each(|surface| {
            surface.poll();
        });
        self.export.poll();
    }

    /// Starts what the page always shows, the first time it is shown.
    fn want(&mut self, project: &Arc<Project>, blocking: bool, ctx: &egui::Context) {
        if !matches!(self.detections, Job::Idle) {
            return;
        }
        let shared = Arc::clone(project);
        self.detections.start(blocking, ctx, move || shared.detect_tools(None).map_err(text));
        let shared = Arc::clone(project);
        self.capabilities.start(blocking, ctx, move || Ok(shared.capabilities()));
        let shared = Arc::clone(project);
        self.main.start(blocking, ctx, move || shared.find_main(limits(), false).map_err(text));
        let shared = Arc::clone(project);
        self.libraries.start(blocking, ctx, move || shared.identify_functions(None, true, false).map_err(text));
    }

    /// Saves the triage report, and the guided reports shown on the page, to `path`: Markdown, or a JSON array of
    /// the reports for a `.json` name. An existing file is left alone.
    fn save(&mut self, project: &Arc<Project>, path: PathBuf, blocking: bool, ctx: &egui::Context) {
        let mut reports: Vec<WorkflowReport> = self.main.ready().cloned().into_iter().collect();
        reports.extend(self.surfaces.iter().filter_map(|surface| surface.ready().cloned()));
        let project = Arc::clone(project);
        self.export.start(blocking, ctx, move || {
            reports.insert(0, project.triage_report(limits()).map_err(text)?);
            let json = path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
            let document = if json {
                serde_json::to_string_pretty(&reports).map_err(|error| error.to_string())?
            } else {
                reports.iter().map(WorkflowReport::markdown).collect::<Vec<_>>().join("\n")
            };
            let mut file = std::fs::File::create_new(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            std::io::Write::write_all(&mut file, document.as_bytes())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            Ok(path)
        });
    }
}

pub(crate) fn show(ui: &mut Ui, workspace: &mut Workspace) {
    let mut page = std::mem::take(&mut workspace.assessment);
    page.want(&workspace.project, workspace.blocking(), ui.ctx());
    let blocking = workspace.blocking();
    workspace.findings.want(&workspace.project, &workspace.annotations_epoch, blocking, ui.ctx());
    let mut target = None;
    export_form(ui, workspace, &mut page);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        identity(ui, workspace, &page);
        hidden_code(ui, workspace, &page, &mut target);
        start_here(ui, workspace, &page, &mut target);
        capabilities(ui, &page);
        libraries(ui, &page, &mut target);
        surfaces(ui, workspace, &mut page, &mut target);
        file_facts(ui, workspace, &mut target);
    });
    workspace.assessment = page;
    if let Some(address) = target {
        workspace.goto(address);
    }
}

fn export_form(ui: &mut Ui, workspace: &Workspace, page: &mut Assessment) {
    ui.horizontal(|ui| {
        let Some(path) = &mut page.export_path else {
            if ui.button("Save assessment...").clicked() {
                let mut name = workspace.path.file_name().unwrap_or_default().to_os_string();
                name.push(".assessment.md");
                page.export_path = Some(workspace.path.with_file_name(name).to_string_lossy().into_owned());
                // What an earlier save said is not about this one.
                page.export = Job::Idle;
            }
            let refresh = ui.button("Refresh").on_hover_text("Compute the page again, with the names given since");
            if refresh.clicked() {
                *page = Assessment::default();
                page.want(&workspace.project, workspace.blocking(), ui.ctx());
            }
            if let Some(path) = page.export.ready() {
                ui.label(RichText::new(format!("Saved {}", path.display())).color(theme::DIM));
            }
            return;
        };
        ui.label("Save as .md or .json");
        ui.add(TextEdit::singleline(path).desired_width(420.0).font(egui::TextStyle::Monospace));
        let path = PathBuf::from(path.trim());
        let close = if page.export.is_running() {
            ui.spinner();
            false
        } else {
            if ui.add_enabled(!path.as_os_str().is_empty(), egui::Button::new("Save")).clicked() {
                page.save(&workspace.project, path, workspace.blocking(), ui.ctx());
            }
            ui.button("Cancel").clicked()
        };
        if close || page.export.ready().is_some() {
            page.export_path = None;
        }
    });
    if page.export_path.is_some()
        && let Some(error) = page.export.error()
    {
        ui.label(RichText::new(error).color(theme::WARNING));
    }
}

fn heading(ui: &mut Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong().size(15.0));
}

fn note(ui: &mut Ui, message: impl Into<String>) {
    ui.label(RichText::new(message).color(theme::DIM));
}

fn waiting(ui: &mut Ui, message: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        note(ui, message);
    });
}

/// Shows a job's result, its error, or that it is still running.
fn when_ready<'a, T: Send + 'static>(ui: &mut Ui, job: &'a Job<T>, message: &str) -> Option<&'a T> {
    if let Some(error) = job.error() {
        ui.label(RichText::new(error).color(theme::WARNING));
    } else if job.ready().is_none() {
        waiting(ui, message);
    }
    job.ready()
}

fn link(ui: &mut Ui, at: u64, target: &mut Option<u64>) {
    if ui.link(mono(format!("{at:#x}"), theme::LINK)).clicked() {
        *target = Some(at);
    }
}

fn grid(ui: &mut Ui, id: &str, rows: impl FnOnce(&mut Ui)) {
    egui::Grid::new(id).num_columns(2).spacing([16.0, 4.0]).show(ui, rows);
}

fn field(ui: &mut Ui, name: &str, value: &str) {
    ui.label(RichText::new(name).color(theme::DIM));
    ui.add(egui::Label::new(RichText::new(value).monospace()).wrap());
    ui.end_row();
}

fn hides_code(kind: DetectionKind) -> bool {
    matches!(kind, DetectionKind::Packer | DetectionKind::Protector | DetectionKind::Cryptor)
}

/// The facts shown at the top of the page rather than with the file's hashes.
const IDENTITY: [&str; 9] =
    ["Kind", "Type", "Subsystem", "Platform", "Built", ".NET", "Signed", "Stripped", "Hardening"];

fn identity(ui: &mut Ui, workspace: &Workspace, page: &Assessment) {
    let binary = &workspace.project.binary;
    let format = match binary.format {
        Format::Elf => "ELF".to_owned(),
        Format::Pe => "PE".to_owned(),
        Format::MachO => "Mach-O".to_owned(),
        Format::Raw => "Raw firmware".to_owned(),
        other => format!("{other:?}"),
    };
    ui.label(RichText::new(format!("{format} for {}", binary.arch)).strong().size(17.0));
    let facts = workspace.triage.ready().map(|triage| facts(&triage.details)).unwrap_or_default();
    let facts: Vec<_> = facts.into_iter().filter(|(name, _)| IDENTITY.contains(name)).collect();
    if !facts.is_empty() {
        grid(ui, "assessment-identity", |ui| facts.iter().for_each(|(name, value)| field(ui, name, value)));
    }
    heading(ui, "Built with");
    let Some(found) = when_ready(ui, &page.detections, "Matching toolchain signatures") else { return };
    if found.detections.is_empty() {
        note(ui, "No compiler, linker or packer signature matched.");
    }
    for detection in &found.detections {
        ui.horizontal_wrapped(|ui| {
            let color = if hides_code(detection.kind) { theme::WARNING } else { theme::TEXT };
            let mut name = detection.name.clone();
            if !detection.versions.is_empty() {
                name.push_str(&format!(" {}", detection.versions.join(", ")));
            }
            ui.label(RichText::new(name).color(color)).on_hover_text(detection.evidence.join("\n"));
            let certainty = match detection.confidence {
                DetectionConfidence::Strong => "",
                DetectionConfidence::Tentative => ", tentative",
            };
            note(ui, format!("{}{certainty}", label(&detection.kind)));
        });
    }
    for warning in &found.warnings {
        ui.label(RichText::new(warning).color(theme::WARNING));
    }
}

fn hidden_code(ui: &mut Ui, workspace: &Workspace, page: &Assessment, target: &mut Option<u64>) {
    heading(ui, "Packed or encrypted");
    let Some(triage) = when_ready(ui, &workspace.triage, "Measuring entropy") else { return };
    for region in &triage.encrypted_or_packed_code {
        ui.horizontal_wrapped(|ui| {
            link(ui, region.address, target);
            ui.label(RichText::new(region.explain()).color(theme::WARNING));
        });
    }
    let packers = page
        .detections
        .ready()
        .map_or(0, |found| found.detections.iter().filter(|detection| hides_code(detection.kind)).count());
    if !triage.encrypted_or_packed_code.is_empty() {
        note(ui, "No functions are listed there: the code is probably unpacked or decrypted at run time.");
    } else if packers > 0 {
        ui.label(RichText::new("A packer or protector signature matched (see above).").color(theme::WARNING));
    } else {
        note(ui, "No code region reads as packed or encrypted, by entropy and by how much of it decodes.");
    }
    // The hints name the regions above again.
    let shown = |hint: &str| triage.encrypted_or_packed_code.iter().any(|region| hint.ends_with(&region.explain()));
    let hints: Vec<&String> = triage.hints.iter().filter(|hint| !shown(hint)).collect();
    if !hints.is_empty() {
        heading(ui, "Worth noting");
    }
    for hint in hints {
        ui.label(format!("•  {hint}"));
    }
}

fn start_here(ui: &mut Ui, workspace: &Workspace, page: &Assessment, target: &mut Option<u64>) {
    heading(ui, "Start here");
    if let Some([established, unknown, questions]) = workspace.findings.counts()
        && established + unknown + questions > 0
    {
        ui.label(format!(
            "Already recorded: {established} established, {unknown} unknown, {questions} questions (see Findings)"
        ));
    }
    if let Some(report) = when_ready(ui, &page.main, "Looking for the program's own entry") {
        let candidates = report.sections.iter().filter(|section| section.title == "Candidates");
        let candidates: Vec<&Finding> = candidates.flat_map(|section| &section.findings).collect();
        for finding in &candidates {
            finding_row(ui, finding, target);
        }
        if candidates.is_empty() {
            report.summary.iter().for_each(|line| note(ui, line));
        }
    }
    if let Some(entry) = workspace.project.binary.entry {
        ui.horizontal(|ui| {
            note(ui, "Entry point");
            link(ui, entry, target);
        });
    }
}

fn capabilities(ui: &mut Ui, page: &Assessment) {
    heading(ui, "What it can do");
    let Some(found) = when_ready(ui, &page.capabilities, "Matching imports and strings") else { return };
    if found.is_empty() {
        note(ui, "No capability rule matched its imports and strings.");
        return;
    }
    note(ui, "From imports and strings: the building blocks are there, not proof that they run.");
    let mut areas: Vec<&str> = found.iter().map(|capability| &*capability.category).collect();
    areas.sort_unstable();
    areas.dedup();
    grid(ui, "assessment-capabilities", |ui| {
        for area in areas {
            ui.label(RichText::new(area).color(theme::DIM));
            ui.horizontal_wrapped(|ui| {
                let named = found.iter().filter(|capability| capability.category == area);
                for (index, capability) in named.enumerate() {
                    if index > 0 {
                        note(ui, "·");
                    }
                    ui.label(&*capability.name).on_hover_text(capability.evidence.join("\n"));
                }
            });
            ui.end_row();
        }
    });
}

fn libraries(ui: &mut Ui, page: &Assessment, target: &mut Option<u64>) {
    heading(ui, "Library code");
    let Some(found) = when_ready(ui, &page.libraries, "Matching library signatures") else { return };
    if found.matches.is_empty() {
        note(ui, "No function matches a library signature.");
    }
    for (origin, count) in found.by_origin() {
        let functions = if count == 1 { "function matches" } else { "functions match" };
        ui.label(format!("{count} {functions} {origin}"));
    }
    for warning in &found.warnings {
        ui.label(RichText::new(warning).color(theme::WARNING));
    }
    if found.matches.is_empty() {
        return;
    }
    CollapsingHeader::new("Names").id_salt("assessment-library-names").show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for matched in found.matches.iter().take(NAMES) {
                let name = ui.link(mono(&matched.name, theme::LINK));
                if name.on_hover_text(format!("{:#x}, {}", matched.address, matched.origin())).clicked() {
                    *target = Some(matched.address);
                }
            }
        });
        if found.matches.len() > NAMES {
            note(ui, format!("... and {} more", found.matches.len() - NAMES));
        }
    });
}

fn surfaces(ui: &mut Ui, workspace: &Workspace, page: &mut Assessment, target: &mut Option<u64>) {
    heading(ui, "Guided reports");
    for (surface, job) in SURFACES.iter().zip(&mut page.surfaces) {
        if matches!(job, Job::Idle) {
            ui.horizontal(|ui| {
                if ui.button(surface.title).clicked() {
                    let (project, run) = (Arc::clone(&workspace.project), surface.run);
                    job.start(workspace.blocking(), ui.ctx(), move || run(&project).map_err(text));
                }
                note(ui, surface.about);
            });
            continue;
        }
        CollapsingHeader::new(surface.title).default_open(true).show(ui, |ui| {
            if let Some(report) = when_ready(ui, job, "Reading the code") {
                report_view(ui, report, target);
            }
        });
    }
}

/// A guided report: its summary, every section with the count of what it leaves out, and its limits.
fn report_view(ui: &mut Ui, report: &WorkflowReport, target: &mut Option<u64>) {
    for line in &report.summary {
        ui.label(line);
    }
    let (empty, sections): (Vec<_>, Vec<_>) =
        report.sections.iter().partition(|section| section.total == 0 && section.excerpt.is_none());
    if !empty.is_empty() {
        let titles: Vec<&str> = empty.iter().map(|section| section.title.as_str()).collect();
        note(ui, format!("Nothing under: {}", titles.join(", ")));
    }
    for section in sections {
        ui.add_space(4.0);
        let count = if section.truncated {
            format!("{} of {} shown", section.findings.len(), section.total)
        } else {
            section.total.to_string()
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(&section.title).strong());
            note(ui, count);
        });
        for finding in &section.findings {
            finding_row(ui, finding, target);
        }
        if let Some(excerpt) = &section.excerpt {
            ui.label(RichText::new(&excerpt.text).monospace());
        }
    }
    if !report.limitations.is_empty() {
        ui.add_space(4.0);
        note(ui, "Limits of this report");
        for limitation in &report.limitations {
            ui.label(RichText::new(format!("•  {limitation}")).color(theme::DIM).small());
        }
    }
}

fn finding_row(ui: &mut Ui, finding: &Finding, target: &mut Option<u64>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(mono(format!("{:<8}", finding.confidence.as_str()), theme::DIM));
        if let Some(at) = finding.address {
            link(ui, at, target);
        }
        ui.label(&finding.observation);
    });
    ui.indent("evidence", |ui| {
        for evidence in finding.evidence.iter().take(EVIDENCE) {
            ui.label(RichText::new(evidence).color(theme::DIM).small());
        }
        let rest = finding.evidence.get(EVIDENCE..).unwrap_or_default();
        if !rest.is_empty() {
            let more = ui.label(RichText::new(format!("+ {} more", rest.len())).color(theme::FAINT).small());
            more.on_hover_text(rest.join("\n"));
        }
    });
}

fn file_facts(ui: &mut Ui, workspace: &Workspace, target: &mut Option<u64>) {
    heading(ui, "File");
    let Some(triage) = when_ready(ui, &workspace.triage, "Hashing") else { return };
    grid(ui, "assessment-file", |ui| file_grid(ui, workspace, triage));
    ui.add_space(10.0);
    note(ui, format!("Entropy {:.2} bits per byte", triage.entropy));
    entropy_chart(ui, &triage.entropy_profile);
    if triage.sections.is_empty() {
        return;
    }
    ui.add_space(10.0);
    note(ui, "Sections");
    egui::Grid::new("assessment-sections").num_columns(4).striped(true).spacing([16.0, 2.0]).show(ui, |ui| {
        for section in &triage.sections {
            ui.label(RichText::new(&section.name).monospace());
            link(ui, section.address, target);
            ui.label(mono(&section.perms, theme::DIM));
            let color = if section.entropy > 7.2 { theme::WARNING } else { theme::TEXT };
            ui.label(mono(format!("{:.2}", section.entropy), color));
            ui.end_row();
        }
    });
}

fn file_grid(ui: &mut Ui, workspace: &Workspace, triage: &Triage) {
    field(ui, "Size", &format!("{} bytes", triage.image_size));
    field(ui, "SHA-256", &triage.image_hashes.sha256);
    field(ui, "SHA-1", &triage.image_hashes.sha1);
    field(ui, "MD5", &triage.image_hashes.md5);
    if let Some(imphash) = &triage.imphash {
        field(ui, "Imphash", imphash);
    }
    for (name, value) in facts(&triage.details) {
        if !IDENTITY.contains(&name) {
            field(ui, name, &value);
        }
    }
    if let Some(overlay) = workspace.project.binary.overlay {
        field(ui, "Overlay", &format!("{} bytes at file offset {:#x}", overlay.size, overlay.file_offset));
    }
}

/// What the format's own headers say, as (label, value) pairs.
fn facts(details: &Details) -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    let mut fact = |label, value: String| {
        if !value.is_empty() {
            facts.push((label, value));
        }
    };
    match details {
        Details::Pe(pe) => {
            fact("Built", format!("{} UTC", pe.timestamp_utc));
            fact("Subsystem", pe.subsystem.to_owned());
            fact("Linker", pe.linker_version.clone());
            fact("Mitigations", pe.characteristics.join(", "));
            fact("Signed", yes_no(pe.signed).to_owned());
            if pe.dotnet {
                fact(".NET", "yes: the code is IL".to_owned());
            }
            if !pe.rich.is_empty() {
                fact("Rich header", format!("{} tool entries", pe.rich.len()));
            }
        }
        Details::Elf(elf) => {
            fact("Kind", format!("{}{}", elf.kind, if elf.pie { " (PIE)" } else { "" }));
            fact("Interpreter", elf.interpreter.clone().unwrap_or_default());
            fact("Needed", elf.needed.join(", "));
            fact("Hardening", format!("NX {}, RELRO {}", yes_no(elf.nx), elf.relro));
            fact("Build ID", elf.build_id.clone().unwrap_or_default());
            fact("Stripped", yes_no(elf.stripped).to_owned());
        }
        Details::MachO(macho) => {
            fact("Type", macho.file_type.to_owned());
            if let (Some(platform), Some(min_os)) = (&macho.platform, &macho.min_os) {
                fact("Platform", format!("{platform} {min_os}"));
            }
            fact("Libraries", macho.dylibs.join(", "));
            fact("Flags", macho.flags.join(", "));
            fact("UUID", macho.uuid.clone().unwrap_or_default());
            fact("Signed", yes_no(macho.code_signature).to_owned());
            if macho.encrypted {
                fact("Encrypted", "yes".to_owned());
            }
        }
        Details::None => {}
    }
    facts
}

/// Bars of entropy across the file, scaled to 8 bits per byte.
fn entropy_chart(ui: &mut Ui, profile: &[f64]) {
    let width = ui.available_width().min(520.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 56.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 3.0, theme::BACKGROUND);
    let bar = rect.width() / profile.len().max(1) as f32;
    for (index, &bits) in profile.iter().enumerate() {
        let height = rect.height() * (bits as f32 / 8.0);
        let x = rect.left() + index as f32 * bar;
        let color = if bits > 7.2 { theme::WARNING } else { theme::BAND_FUNCTION };
        painter.rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(x + 0.5, rect.bottom() - height),
                egui::pos2(x + bar - 0.5, rect.bottom()),
            ),
            0.0,
            color,
        );
    }
}
