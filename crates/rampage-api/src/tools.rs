//! The analysis tools AI models call, shared by the MCP server and the UI's assistant: each has a name, a
//! description, a JSON schema for its input, and a handler that runs it against a project.

use crate::tool_views::{
    SummaryPages, ToolView, ToolViewKind, project_function_graph, project_function_summary, project_tool_view,
};
use crate::workflows::{WORKFLOWS, Workflow};
use crate::{ApiError, FunctionsQuery, ListQuery, Packs, Project, StringsQuery, WorkflowReport, XrefQuery};
use schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::sync::Arc;

/// Results longer than this are cut, so that one large answer cannot crowd out the conversation. Workflow reports
/// and import receipts fit themselves below it instead, preserving valid JSON and whole-operation status.
pub(crate) const MAX_RESULT_CHARS: usize = 60_000;
/// What a result cut at [`MAX_RESULT_CHARS`] ends with.
const TRUNCATION_MARKER: &str = "... (truncated: ask for a narrower range, a smaller count, or a page)";
/// The longest result text a tool is fitted to: [`MAX_RESULT_CHARS`] and room for [`TRUNCATION_MARKER`]. MCP tools
/// declare it so that clients with a smaller default (Claude Code keeps 50,000 characters) show a full page whole.
pub const RESULT_LIMIT_CHARS: usize = MAX_RESULT_CHARS + 1024;
const _: () = assert!(TRUNCATION_MARKER.len() <= RESULT_LIMIT_CHARS - MAX_RESULT_CHARS);
const MAX_SLEIGH_REQUEST_BYTES: usize = 1024 * 1024;
const DEFAULT_PAGE: usize = 100;
const MAX_PDB_DETAIL_BYTES: usize = 4096;
const MAX_PDB_ERROR_BYTES: usize = 1024;

mod arguments;
mod debug_tools;
#[cfg(test)]
mod patch_dispatch_tests;
pub use debug_tools::{DebugTool, debug_tools, debug_tools_with};
mod integrity_page;
mod patch_page;
pub(crate) mod search_page;
mod signature_page;
use signature_page::identify_page;

type BorrowedHandler = Box<dyn Fn(&Project, Value) -> Result<Value, String> + Send + Sync>;
type SharedHandler = Box<dyn Fn(&mut Arc<Project>, Value) -> Result<SharedResult, String> + Send + Sync>;

struct SharedResult {
    value: Value,
    transition: Option<AnnotationTransition>,
}

struct AnnotationTransition {
    before: Arc<()>,
    after: Arc<()>,
}

impl SharedResult {
    fn read(value: Value) -> Self {
        Self { value, transition: None }
    }

    fn patch(value: Value, outcome: &crate::PatchOutcome) -> Self {
        Self {
            value,
            transition: Some(AnnotationTransition {
                before: Arc::clone(&outcome.before_annotation_revision),
                after: Arc::clone(&outcome.after_annotation_revision),
            }),
        }
    }
}

enum Handler {
    Borrowed(BorrowedHandler),
    /// Annotation handlers in this branch install their returned `PatchOutcome.project` themselves.
    Shared(SharedHandler),
}

/// A set of related tools. MCP clients see the core group first and enable the others when they need them, so the
/// tool list stays short as it grows; the UI's assistant offers every tool of every group that works on the open
/// binary ([`tools`], not the [`file_tools`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    Core,
    Detection,
    Types,
    Runtime,
    Diagnostics,
    DotNet,
    Android,
    Carve,
    Formats,
    /// Read-only sessions with operator-started GDB remote stubs. Not in [`Group::ALL`]: only an MCP server started
    /// with debug endpoints has it.
    Debug,
    /// The flywheel's improvement tools over a training corpus. Not in [`Group::ALL`]: only an MCP server started
    /// with `--corpus` has it.
    Improve,
}

impl Group {
    pub const ALL: [Group; 9] = [
        Group::Core,
        Group::Detection,
        Group::Types,
        Group::Runtime,
        Group::Diagnostics,
        Group::DotNet,
        Group::Android,
        Group::Carve,
        Group::Formats,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Group::Core => "core",
            Group::Detection => "detection",
            Group::Types => "types",
            Group::Runtime => "runtime",
            Group::Diagnostics => "diagnostics",
            Group::DotNet => "dotnet",
            Group::Android => "android",
            Group::Carve => "carve",
            Group::Formats => "formats",
            Group::Debug => "debug",
            Group::Improve => "improve",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Group::Core => {
                "Layout, functions, disassembly, decompilation, xrefs, search, strings, imports, exports, \
                 annotations with undo/redo and batches, the findings ledger, assembly and checked byte patches, \
                 raw/Sleigh decode inspection, class metadata (language_metadata: demangled names, Objective-C \
                 classes and Swift types; class_evidence: C++ vtables/RTTI), and the \
                 guided workflows (triage_report, find_main, network_surface, \
                 persistence_surface, string_decoding, diff_builds)."
            }
            Group::Detection => {
                "Heuristic databases and rules: packer/compiler detection, library-function signatures (identify and \
                 build), capability tags, YARA and capa rules, and the find_crypto workflow."
            }
            Group::Types => {
                "Project type libraries, C headers, signatures, type declarations and globals, \
                 reviewed checked DWARF/PDB type and signature import, explicit identity-matched PDB names, and \
                 CMSIS-SVD peripheral maps."
            }
            Group::Runtime => {
                "Memory snapshot evidence: captured pointer slots, pointer comparisons across captures, runtime \
                 bytes against the original Mach-O, ARM64 indirect-branch windows."
            }
            Group::Diagnostics => {
                "Bounded entry/decode evidence and unreliable-code diagnostics, and explicit ARM64 jump-table checks."
            }
            Group::DotNet => "Managed (.NET) metadata (types, methods, properties, P/Invokes, attributes) and CIL.",
            Group::Android => {
                "Android APKs and DEX files: the manifest (package, SDK levels, permissions with protection levels, \
                 components, intent filters, start-at-boot receivers), native libraries with JNI exports linked to \
                 native methods, the capture APIs the code invokes (with permissions and boot reachability), DEX \
                 classes and methods, and Dalvik bytecode."
            }
            Group::Carve => concat!(
                "Scan files for embedded executables/containers, inventory ",
                "standalone ZIP32 metadata without extraction, and list and extract firmware filesystem images ",
                "(SquashFS, ext2/3/4, Android sparse and OTA payloads, cpio, tar, UBI/UBIFS), inventory the network endpoints of a ",
                "binary or extracted tree as a router blocklist, and map what a binary can capture (audio input, camera, ",
                "screen, input) and send (privacy_surface), and diff two versions of an update (diff_firmware)."
            ),
            Group::Formats => {
                "Toolchain and container metadata: Go build info, Rust dependency audit data, PE resources and load config, PyInstaller archives and WebAssembly modules; firmware integrity checks (CRC/checksum fields, recomputed after patches) and patched-image export in the original container."
            }
            Group::Debug => {
                "Sessions with the operator-allowed GDB remote stubs: connect, status, registers, memory, modules and \
                 memory maps, snapshot to a file, binding to a project for static evidence; all-stop execution \
                 control (continue, wait, interrupt, step, breakpoints and watchpoints by runtime address, \
                 epoch-checked); detach. Memory and register writes and kill only when the operator's flags allow \
                 them; no signal delivery."
            }
            Group::Improve => {
                "Improve rampage's library-identification signatures on the flywheel corpus: training-split \
                 failures, candidate signature rows in a scratch pack, the fast and held-out gates (held-out \
                 metrics only), and promotion with provenance and a revert id."
            }
        }
    }
}

impl std::str::FromStr for Group {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Group::ALL.into_iter().find(|group| group.name() == text).ok_or_else(|| {
            let names: Vec<&str> = Group::ALL.iter().map(|group| group.name()).collect();
            format!("unknown tool group `{text}` (groups: {})", names.join(", "))
        })
    }
}

pub struct Tool {
    pub group: Group,
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    /// Acts on a person's view of the binary (`show_address`), so only clients with one offer it.
    pub interactive: bool,
    pub effect: Effect,
    /// Whether MCP should open and refresh the persistent annotation sidecar before calling this tool.
    pub reads_annotations: bool,
    handler: Handler,
}

impl Tool {
    fn without_annotations(self) -> Self {
        Self { reads_annotations: false, ..self }
    }
    fn interactive(self) -> Self {
        Self { interactive: true, effect: Effect::ShowAddress, ..self }
    }

    fn annotates(self) -> Self {
        Self { effect: Effect::Annotations, ..self }
    }

    /// The tool as the Anthropic Messages API describes one.
    pub fn definition(&self) -> Value {
        serde_json::json!({ "name": self.name, "description": self.description, "input_schema": self.input_schema })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Effect {
    /// Writes nothing. The MCP server lists a file tool with this effect as read-only (`readOnlyHint`), so a tool
    /// that writes a file, the annotations or a debug target must declare that effect instead.
    #[default]
    None,
    Annotations,
    ShowAddress,
    FileWrite,
    /// Changes a debug target's execution state: resumes, steps, interrupts, inserts or removes breakpoints,
    /// detaches or (with the operator's consent) kills. Not read-only, not idempotent, and reaches outside rampage.
    Execution,
    /// Writes a debug target's memory or registers. Destructive, not idempotent, and reaches outside rampage.
    TargetWrite,
}

/// The JSON schema of a tool taking arguments `A`.
pub(crate) fn schema<A: JsonSchema>() -> Value {
    let mut schema = serde_json::to_value(schemars::schema_for!(A)).unwrap_or_default();
    if let Some(object) = schema.as_object_mut() {
        object.remove("$schema");
        object.remove("title");
        object.entry("properties").or_insert_with(|| serde_json::json!({}));
    }
    schema
}

fn tool<A, R>(
    group: Group,
    name: &'static str,
    description: &'static str,
    run: fn(&Project, A) -> Result<R, ApiError>,
) -> Tool
where
    A: DeserializeOwned + JsonSchema + 'static,
    R: Serialize + 'static,
{
    let handler = move |project: &Project, input: Value| -> Result<Value, String> {
        let arguments: A = arguments(input)?;
        let result = run(project, arguments).map_err(|error| error_chain(&error))?;
        serde_json::to_value(result).map_err(|error| error.to_string())
    };
    Tool {
        group,
        name,
        description,
        input_schema: schema::<A>(),
        interactive: false,
        effect: Effect::None,
        reads_annotations: true,
        handler: Handler::Borrowed(Box::new(handler)),
    }
}

/// A tool's JSON `input` read as arguments `A`, or an error the model can read.
pub(crate) fn arguments<A: DeserializeOwned>(input: Value) -> Result<A, String> {
    serde_json::from_value(input).map_err(|error| format!("invalid arguments: {error}"))
}

pub(crate) fn error_chain(error: &ApiError) -> String {
    let mut text = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// A tool that works without a loaded binary: on a file path no loader needs to open first (carve), or on the
/// data packs in effect alone (list_packs).
pub struct FileTool {
    /// What calling the tool changes: [`Effect::FileWrite`] for a tool that writes files where the caller says.
    pub effect: Effect,
    pub group: Group,
    pub name: &'static str,
    pub description: &'static str,
    /// The whole input schema; a tool taking a file has a required `path` argument.
    pub input_schema: Value,
    handler: fn(&Packs, Value) -> Result<Value, String>,
}

impl FileTool {
    /// Runs the tool with `input` and the `packs` in effect, returning its JSON result or an error the caller can
    /// read.
    pub fn call(&self, packs: &Packs, input: Value) -> Result<Value, String> {
        (self.handler)(packs, input)
    }
}

#[derive(serde::Deserialize, JsonSchema)]
struct CarveArgs {
    /// Path to the file to scan; any regular file, not only one rampage can load.
    path: String,
    /// Candidates to skip, for paging.
    offset: Option<usize>,
    /// Candidates per page (default and at most 100).
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ClassEvidenceArgs {
    /// MSVC vftables to skip.
    vftable_offset: Option<usize>,
    /// MSVC vftables per page (default 16, compact 100).
    #[schemars(range(min = 1, max = 100))]
    vftable_limit: Option<usize>,
    /// RTTI classes to skip.
    rtti_class_offset: Option<usize>,
    /// RTTI classes per page (default 50, compact 200).
    #[schemars(range(min = 1, max = 200))]
    rtti_class_limit: Option<usize>,
    /// Class or base name substring.
    contains: Option<String>,
    /// A function: the classes whose vtable holds it.
    method: Option<String>,
    /// Drop slot lists; RTTI rows as name, vtable, slot_count.
    compact: Option<bool>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ObjcSendsArgs {
    /// Only the sends of the function containing this address or name (default: the whole binary).
    at: Option<String>,
    /// Only sends of this selector, such as `initWithFrame:`.
    selector: Option<String>,
    /// Sends to skip, for paging.
    offset: Option<usize>,
    /// Sends per page, 1..=500 (default 100).
    #[schemars(range(min = 1, max = 500))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExceptionHandlerArgs {
    /// `functions` (default) or `throws`.
    list: Option<crate::cpp_exceptions::ExceptionList>,
    /// Only the tables of the function containing this address or name (functions list only).
    function: Option<String>,
    /// Rows to skip, for paging.
    offset: Option<usize>,
    /// With `function`: try blocks, cleanups and scopes of each row to skip, for paging a capped row.
    detail_offset: Option<usize>,
    /// Rows per page, 1..=100 (default 50), additionally bounded to 60000 JSON bytes.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PyInstallerArchiveArgs {
    /// Path to any regular file, such as a PyInstaller-built executable; it is not opened as a project.
    path: std::path::PathBuf,
    /// TOC entries to skip, for paging.
    offset: Option<usize>,
    /// TOC entries per page, 1..=100 (default 100), additionally bounded to 60000 JSON bytes.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct WasmModuleArgs {
    /// Path to any regular file, such as a .wasm module; it is not opened as a project.
    path: std::path::PathBuf,
    /// The list to page; omit it for the summary alone.
    list: Option<crate::WasmList>,
    /// List items to skip, for paging.
    offset: Option<usize>,
    /// List items per page, 1..=100 (default 100), additionally bounded to 60000 JSON bytes.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchiveInventoryArgs {
    /// Explicit standalone single-disk ZIP32 file or static (`ar`) library; never a binary or member path.
    path: std::path::PathBuf,
    /// Matching records to skip, not a native-image or byte offset.
    offset: Option<usize>,
    /// Records per page, 1..=100, additionally bounded to 60000 JSON bytes.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<usize>,
    /// Case-sensitive UTF-8 byte substring of the full raw name, before display truncation.
    contains: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListDirArgs {
    /// A directory (not a symlink to one).
    path: std::path::PathBuf,
    /// next_cursor of the previous page.
    cursor: Option<String>,
    /// Entries per page, 1..=500 (default 100).
    #[schemars(range(min = 1, max = 500))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FsListArgs {
    /// Any regular file holding the image.
    path: std::path::PathBuf,
    /// Byte offset of the image in the file (default 0), e.g. from carve.
    image_offset: Option<crate::FileOffset>,
    /// The image's length (default: to the end of the file).
    image_length: Option<crate::FileOffset>,
    /// Entry paths to a nested image, outermost first, e.g. ["system.img"] in an OTA payload.
    inner: Option<Vec<String>>,
    /// Only entries at or below this path.
    prefix: Option<String>,
    /// Entries to skip.
    offset: Option<usize>,
    /// Entries per page, 1..=1000 (default 200).
    #[schemars(range(min = 0, max = 1000))]
    limit: Option<usize>,
    /// Files and bytes per directory, largest files, extensions and setuid files instead of entries.
    summary: Option<bool>,
    /// Member files to return as text instead of entries (1..=16, links followed, binary refused with a hex head);
    /// offset/limit then page each file's lines.
    read: Option<Vec<String>>,
    /// With read: false returns the lines without their numbers.
    line_numbers: Option<bool>,
    /// With read: keep lines containing any; a directory then reads its files (limit 0: paths left out).
    contains: Option<crate::Fragments>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DiffFirmwareArgs {
    /// The older version: an update file, image, executable or directory.
    path: std::path::PathBuf,
    /// The newer version; "added" means only here.
    other: std::path::PathBuf,
    /// An embedded image in path, as fs_list or binary_info take it.
    image_offset: Option<crate::FileOffset>,
    image_length: Option<crate::FileOffset>,
    /// Nested image chain in path, as fs_list's inner.
    inner: Option<Vec<String>>,
    other_image_offset: Option<crate::FileOffset>,
    other_image_length: Option<crate::FileOffset>,
    other_inner: Option<Vec<String>>,
    /// Raw selector (as `raw`) for headerless code in path.
    as_raw: Option<Value>,
    /// Raw selector for other; defaults to as_raw when that has no length.
    other_as_raw: Option<Value>,
    /// An id from a previous result: that pair in full, or with list or function.
    component: Option<String>,
    /// changed, added, removed, unchanged, strings, endpoints or files, paged by offset/limit.
    list: Option<String>,
    /// Old address or name (new:NAME for the newer side): an instruction diff.
    function: Option<String>,
    offset: Option<usize>,
    /// Rows per page, 1..=500 (default 100).
    limit: Option<usize>,
    /// Default 60000, at most 600000.
    timeout_ms: Option<u64>,
    /// Changed code images analysed, default 8, at most 64.
    max_images: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FsExtractArgs {
    path: std::path::PathBuf,
    image_offset: Option<crate::FileOffset>,
    image_length: Option<crate::FileOffset>,
    inner: Option<Vec<String>>,
    /// A new or empty directory; its parent must exist.
    output_dir: std::path::PathBuf,
    /// Entries or directories to write (default all).
    paths: Option<Vec<String>>,
    /// Total bytes written (default 4 GiB, at most 64 GiB).
    max_bytes: Option<crate::FileOffset>,
    /// Entries written (default 100000).
    max_files: Option<u64>,
    /// Bytes per file (default 2 GiB).
    max_file_bytes: Option<crate::FileOffset>,
    /// Decompressed or synthesised bytes per input byte past 64 MiB (default 1000, at most 100000).
    max_ratio: Option<u64>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct QueryDebuggerArgs {
    /// Explicit absolute path of an operator-started LLDB Unix socket in a same-user 0700 directory.
    socket: std::path::PathBuf,
    /// Version 1 read-only query. Copy the returned token into expected_token for subsequent operations.
    request: crate::DebuggerRequest,
    /// End-to-end timeout in milliseconds (1..=30000, default 3000).
    #[schemars(range(min = 1, max = 30000))]
    timeout_ms: Option<u64>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EndpointInventoryArgs {
    /// An executable or other file, or a directory such as fs_extract's output_dir.
    path: std::path::PathBuf,
    /// Images nested in the file, outermost first, as fs_list takes them: the last one's members are scanned. A
    /// scan lists the images among its members under nested_images, each with the inner that reaches it.
    #[serde(default)]
    inner: Vec<String>,
    /// Byte offset of the image in the file, as fs_list takes it.
    image_offset: Option<crate::FileOffset>,
    image_length: Option<crate::FileOffset>,
    /// next_cursor of the previous page of a directory scan.
    cursor: Option<String>,
    /// Files scanned per call (default 200, at most 5000).
    max_files: Option<usize>,
    /// Time budget per call in ms (default 20000, at most 120000).
    timeout_ms: Option<u64>,
    /// Find referencing functions (default true for a file, false for a directory).
    xrefs: Option<bool>,
    /// Emulate candidate string decoders and read their output (default false).
    decode: Option<bool>,
    /// Only rows of these kinds: url, host, ip, local, pin, certificate, package.
    kinds: Option<Vec<String>>,
    /// Endpoint rows returned (default 100, at most 500).
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DexMetadataArgs {
    /// An .apk, .aab, .jar or .dex file, or a directory holding them (paged by cursor).
    path: std::path::PathBuf,
    /// The page to list for one file: classes (default), methods, components, permissions, native_libs,
    /// dex_files or decoded_strings (static decoder methods emulated at constant-argument call sites).
    list: Option<String>,
    /// Only classes whose Java name starts with this (com.example.net or Lcom/example/net/).
    prefix: Option<String>,
    /// Only classes in this package or its subpackages.
    package: Option<String>,
    /// Rows to skip, for paging one file.
    offset: Option<usize>,
    /// Rows per page (default 100, at most 500), also cut to fit the result.
    limit: Option<usize>,
    /// A directory's next_cursor from the previous page.
    cursor: Option<String>,
    /// Files per directory page (default 10, at most 50).
    max_files: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DexCodeArgs {
    /// An .apk, .aab, .jar or .dex file.
    path: std::path::PathBuf,
    /// Lpkg/Class;->name(params)ret, pkg.Class.name, a method index or classes2.dex:12.
    method: String,
    /// Instructions to skip.
    offset: Option<usize>,
    /// Instructions per page (default 200, at most 1000).
    limit: Option<usize>,
    /// Start at the instruction holding this code-unit address (:0012, 0x12 or 18).
    at: Option<String>,
    /// smali (default) or pseudo: structured pseudocode (registers as locals, if/else and loops, Java-like calls),
    /// paged by line with offset/limit.
    view: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EndpointBlocklistArgs {
    /// File or directory to inventory; or give entries.
    path: Option<std::path::PathBuf>,
    /// Hosts, URLs or IP addresses to block instead of scanning.
    entries: Option<Vec<String>>,
    /// Absolute path of a new file or a blocklist this tool wrote (never a symlink).
    output: std::path::PathBuf,
    /// hosts, dnsmasq, dnsmasq_server, unbound, domains or ips.
    format: String,
    /// domain (default: registrable domains) or host.
    level: Option<String>,
    /// Names (with everything under them), IPs or CIDR blocks to keep reachable.
    allow: Option<Vec<String>>,
    /// When given, only entries matching these are written.
    deny: Option<Vec<String>>,
    /// Include local findings: documentation and reserved names and ranges (default false).
    include_local: Option<bool>,
    /// Replace an existing file this tool did not write (default false).
    overwrite: Option<bool>,
    /// As endpoint_inventory's decode.
    decode: Option<bool>,
    max_files: Option<usize>,
    timeout_ms: Option<u64>,
}

/// The image range of the filesystem tools: from `offset` (default 0), for `length` bytes or to the end.
fn image_at(
    offset: Option<crate::FileOffset>,
    length: Option<crate::FileOffset>,
) -> Result<rampage_unpack::At, String> {
    if offset.is_none() && length.is_some() {
        return Err("image_length requires image_offset".into());
    }
    Ok(rampage_unpack::At { offset: offset.map_or(0, |offset| offset.0), length: length.map(|length| length.0) })
}

/// `fs_list`'s and `fs_extract`'s image: as given, or, with no image_offset in a file that starts with no
/// filesystem, the one `carve` validates in it (as a member path reads it), with a note saying so.
fn filesystem_at(
    path: &std::path::Path,
    offset: Option<crate::FileOffset>,
    length: Option<crate::FileOffset>,
) -> Result<(rampage_unpack::At, crate::EmbeddedAt), String> {
    if offset.is_none() && length.is_none() {
        let located = crate::embedded_filesystem(path)?;
        let at = match located {
            crate::EmbeddedAt::Carved(offset) => rampage_unpack::At { offset, length: None },
            _ => rampage_unpack::At::default(),
        };
        return Ok((at, located));
    }
    Ok((image_at(offset, length)?, crate::EmbeddedAt::AsGiven))
}

/// `outcome` with what [`filesystem_at`] found: a note on a result read at a carved filesystem, the carved offsets
/// on an executable's refusal.
fn with_located(outcome: Result<Value, String>, located: crate::EmbeddedAt) -> Result<Value, String> {
    match (outcome, located) {
        (Ok(mut result), crate::EmbeddedAt::Carved(offset)) => {
            if let Some(object) = result.as_object_mut() {
                let note = format!(
                    "the file starts with no filesystem: image_offset {offset} is the one carve validates in it"
                );
                object.insert("image_offset_from".to_owned(), Value::String(note));
            }
            Ok(result)
        }
        (Err(error), crate::EmbeddedAt::Mention(mention)) => Err(format!("{error}; {mention}")),
        (outcome, _) => outcome,
    }
}

/// Every tool that works without a loaded binary.
/// The longest decoder and Sleigh window deadline, in milliseconds.
const MAX_DECODE_TIMEOUT_MS: u64 = 10_000;

pub fn file_tools() -> Vec<FileTool> {
    vec![
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "inspect_sleigh",
            description: "Disassemble a file window with a bundled Sleigh processor, for code no \
                loader opens, and optionally discover functions in it (discover with 1..32 seeds, window at most 4 \
                KiB; listing at most 64 KiB). Open it as a Raw project (`raw`) for every tool. offset, \
                length and base_address map the window: addresses, bases and seeds are internal \
                BYTE coordinates even for word-addressed processors, so never multiply them. Unknown or gated flow is \
                reported, not followed. include_pcode adds p-code (use smaller listing pages). No C decompilation.",
            input_schema: sleigh_file_schema(),
            handler: |_, mut input| {
                check_sleigh_input_budget(&input)?;
                let object = input.as_object_mut().ok_or("Sleigh arguments must be an object")?;
                let path = object
                    .remove("path")
                    .and_then(|value| value.as_str().map(std::path::PathBuf::from))
                    .ok_or("Sleigh path must be a string")?;
                let mut request: crate::sleigh_window::SleighWindowRequest = arguments(input)?;
                // Limits past their cap read the cap, as the listing pages and the report states the limits used.
                let cap = crate::sleigh_window::MAX_SLEIGH_WINDOW_INSTRUCTIONS;
                request.instruction_limit = request.instruction_limit.min(cap);
                request.listing_limit = request.listing_limit.min(cap);
                request.timeout_ms = request.timeout_ms.min(MAX_DECODE_TIMEOUT_MS);
                let report = crate::sleigh_window::inspect_sleigh_file_range(&path, &request)
                    .map_err(|error| error_chain(&error))?;
                serde_json::to_value(report).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "inspect_raw_code",
            description: "Linearly disassemble an explicit 1..4096-byte file window at a base address, architecture \
                and mode you assert (x86/x64/ARM/AArch64, little-endian; ARM needs arm or thumb, others native), \
                without a header, discovery or target following. Returns decoded instructions with source offsets and \
                where decoding stopped; repeat with the continuation range when given.",
            input_schema: raw_file_schema(),
            handler: |_, mut input| {
                if input.to_string().len() > 16_384 {
                    return Err("raw-code arguments exceed input budget".into());
                }
                let object = input.as_object_mut().ok_or("raw-code arguments must be an object")?;
                let path = object
                    .remove("path")
                    .and_then(|value| value.as_str().map(std::path::PathBuf::from))
                    .ok_or("raw-code path must be a string")?;
                let mut request: crate::RawFileRequest = arguments(input)?;
                // More instructions than the cap read the cap; the report's continuation says where to go on.
                request.instruction_limit = request.instruction_limit.min(crate::MAX_RAW_CODE_INSTRUCTIONS);
                let report = crate::inspect_raw_file(&path, &request).map_err(|error| error_chain(&error))?;
                serde_json::to_value(report).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "list_dir",
            description: "List a directory: each entry's name, kind (file, dir, symlink, other; links are never \
                          followed), size and a format sniffed from its first bytes (elf, pe, squashfs, zip, \
                          text, ...). Sorted by name, paged by cursor. \
                          Start here when given a folder.",
            input_schema: schema::<ListDirArgs>(),
            handler: |_, input| {
                let args: ListDirArgs = arguments(input)?;
                let listing =
                    crate::list_dir(&crate::ListDirQuery { path: args.path, cursor: args.cursor, limit: args.limit })?;
                serde_json::to_value(listing).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "decode_file_range",
            description: "Decode a file range with a named codec: lzss-4k, lzss (parameters \
                in `lzss`, from probe_compression), lz4-block, lz4-frame, lzo1x, lzop, \
                gzip, zlib, lzma, lzma2, xz, sysex. expected_output_size is required (a wrong one is \
                refused naming the right one). Returns hashes, consumed/trailing counts, a preview, open_as_raw (a \
                `raw` selector for the decoded bytes; see next), base_candidates (Cortex-M load addresses) \
                and, when words before the range give its length and decoded size, container_record. Limits: 8 MiB \
                in, 16 MiB out, 128:1.",
            input_schema: schema::<DecodeFileArgs>(),
            handler: |_, input| {
                if input.to_string().len() > 16_384 {
                    return Err("decode arguments exceed the input budget".into());
                }
                let args: DecodeFileArgs = arguments(input)?;
                let source = args.source();
                let mut request = source.request()?;
                request.preview_offset = usize::try_from(args.preview_offset.unwrap_or(crate::FileOffset(0)).0)
                    .map_err(|_| "preview offset exceeds host width")?;
                request.preview_size = args.preview_size.unwrap_or(256);
                let decoded = crate::decode_file_range(&args.path, &request).map_err(|error| error_chain(&error))?;
                let record = crate::container_record::find_in_file(
                    &args.path,
                    request.offset,
                    request.length,
                    decoded.receipt.input_consumed,
                    decoded.receipt.output_size,
                );
                let mut value = serde_json::to_value(&decoded.receipt).map_err(|error| error.to_string())?;
                let hints = record.as_ref().map_or_else(Vec::new, |record| record.hints());
                if let Some(record) = record {
                    value["container_record"] = serde_json::to_value(record).map_err(|error| error.to_string())?;
                }
                if let Some(selector) = crate::open_as_raw(&source.arguments(&request)) {
                    let found = rampage_loaders::raw_base::base_candidates(decoded.bytes(), None, &hints);
                    let bases = found.candidates;
                    if !found.rejected_hints.is_empty() {
                        value["rejected_base_hints"] =
                            serde_json::to_value(found.rejected_hints).map_err(|error| error.to_string())?;
                    }
                    let next = crate::compression_probe::base_next(&bases).map_or_else(
                        || crate::OPEN_AS_RAW_NEXT.to_owned(),
                        |base| format!("{} {base}", crate::OPEN_AS_RAW_NEXT),
                    );
                    value["open_as_raw"] = selector;
                    value["base_candidates"] = serde_json::to_value(bases).map_err(|error| error.to_string())?;
                    value["next"] = Value::String(next);
                }
                Ok(value)
            },
        },
        FileTool {
            effect: Effect::FileWrite,
            group: Group::Carve,
            name: "write_decoded_range",
            description: "Decode a file range as decode_file_range does (same arguments, no preview) and write the \
                          whole output to a new file at the absolute output_path, for tools that need a file. Never \
                          replaces a file, writes through a symlink or sets an executable mode.",
            input_schema: schema::<WriteDecodedArgs>(),
            handler: |_, input| {
                if input.to_string().len() > 16_384 {
                    return Err("decode arguments exceed the input budget".into());
                }
                let args: WriteDecodedArgs = arguments(input)?;
                let request = args.source().request()?;
                let written = crate::write_decoded_range(&args.path, &request, &args.output_path, "output_path")
                    .map_err(|error| error_chain(&error))?;
                let bytes = written.decoded.bytes().len();
                let mut value = serde_json::to_value(written.decoded.receipt).map_err(|error| error.to_string())?;
                if let Some(object) = value.as_object_mut() {
                    object.remove("preview");
                }
                value["written"] = serde_json::json!({ "path": written.path, "bytes": bytes });
                Ok(value)
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "probe_compression",
            description: "Find decoder parameters for a compressed stream in a file range (at most 8 MiB), such as a \
                file_layout compressed_component_candidate's payload: a gzip/xz/zlib/LZMA header at the start decodes \
                as framed_stream; else LZSS variants and LZ4 block are swept. Give expected_output_size when a header \
                states it; only then is a candidate confident. Each candidate has decode_arguments for \
                decode_file_range and open_as_raw (a `raw` selector for its decoded bytes).",
            input_schema: probe_compression_schema(),
            handler: |_, mut input| {
                if input.to_string().len() > 16_384 {
                    return Err("probe arguments exceed the input budget".into());
                }
                let object = input.as_object_mut().ok_or("probe arguments must be an object")?;
                let path = object
                    .remove("path")
                    .and_then(|value| value.as_str().map(std::path::PathBuf::from))
                    .ok_or("probe path must be a string")?;
                let request: crate::ProbeCompressionRequest = arguments(input)?;
                let report = crate::probe_compression(&path, &request).map_err(|error| error_chain(&error))?;
                serde_json::to_value(report).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "file_layout",
            description: "Map any file without a loader: fill and occupied regions \
                (hash, entropy), per-block entropy with high and low spans, printable string clusters, the whole \
                SHA-256, and evidence hints such as Cortex-M vector-table candidates and \
                compressed_component_candidate (a header-checked payload with decoded-size words for \
                probe_compression). At most 64 MiB per call (offset/length); capped \
                lists give totals and `continuation` the next call. Use list_strings for every string, \
                inspect_raw_code or inspect_sleigh to decode a region, decode_file_range to decompress one.",
            input_schema: file_layout_schema(),
            handler: |_, mut input| {
                if input.to_string().len() > 16_384 {
                    return Err("file layout arguments exceed the input budget".into());
                }
                let object = input.as_object_mut().ok_or("file layout arguments must be an object")?;
                let path = object
                    .remove("path")
                    .and_then(|value| value.as_str().map(std::path::PathBuf::from))
                    .ok_or("file layout path must be a string")?;
                let request: crate::FileLayoutRequest = arguments(input)?;
                let report = crate::file_layout(&path, &request).map_err(|error| error_chain(&error))?;
                serde_json::to_value(report).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Core,
            name: "inspect_data",
            description: "Inspect 1..1024 image bytes at an address or name (or in a `raw` project) as hex, ASCII and \
                4/8-byte words (pointer candidates, plausible floats), without discovery. view summary omits the \
                hex/ASCII previews. read_data (types) renders typed fields.",
            input_schema: schema::<InspectDataArgs>(),
            handler: |_, input| inspect_data(&crate::Session::default(), input),
        },
        FileTool {
            effect: Effect::None,
            group: Group::Carve,
            name: "archive_inventory",
            description: "List a standalone ZIP file's central directory (names, sizes, offsets) without opening any \
                member: nothing is decompressed, extracted or verified. ZIP64, multi-disk and SFX archives are \
                unsupported, and an archive past the size limits is refused whole. Filter with contains \
                (case-sensitive), page with offset/limit. fs_list and fs_extract read ZIP/APK members. A static \
                library (`ar`: .a, GNU or BSD, MSVC .lib, Mach-O universal) lists its members with the symbols its \
                index gives each, and the path that opens one in any binary tool, `lib.a(member.o)` (`arch` picks a \
                universal slice); import-library members list their import. contains also matches those symbols.",
            input_schema: schema::<ArchiveInventoryArgs>(),
            handler: |_, input| {
                (|| -> Result<Value, String> {
                    if input.to_string().len() > 48_000 {
                        return Err("archive arguments exceed the input byte budget".to_owned());
                    }
                    let args: ArchiveInventoryArgs = arguments(input)?;
                    let query = crate::ArchiveQuery { offset: args.offset, limit: args.limit, contains: args.contains };
                    let output = if crate::is_static_archive(&args.path) {
                        let page =
                            crate::static_archive_inventory(&args.path, &query).map_err(|error| error_chain(&error))?;
                        serde_json::to_value(page)
                    } else {
                        let page = crate::archive_inventory(&args.path, &query).map_err(|error| error_chain(&error))?;
                        serde_json::to_value(page)
                    }
                    .map_err(|error| error.to_string())?;
                    if output.to_string().len() > crate::MAX_ARCHIVE_RESULT_BYTES {
                        return Err("archive result exceeds the JSON byte budget".to_owned());
                    }
                    Ok(output)
                })()
                .map_err(|mut text| {
                    const MARKER: &str = "... [archive error truncated]";
                    if text.len() > 4096 {
                        let mut end = 4096 - MARKER.len();
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        text.truncate(end);
                        text.push_str(MARKER);
                    }
                    text
                })
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Carve,
            name: "fs_list",
            description: "List a firmware filesystem image (SquashFS, ext2/3/4, Android sparse, OTA payload.bin, cpio, \
                          tar, ZIP/APK, UBI/UBIFS, device tree, Inno Setup 6 installer; also gzip, xz, bzip2 or zstd \
                          compressed) in any file: path, type, size, mode, link per entry, paged. image_offset reads one \
                          embedded in a larger file; inner opens nested images. read \
                          returns member files as text (init scripts, configuration), several per call.",
            input_schema: schema::<FsListArgs>(),
            handler: |_, input| {
                let args: FsListArgs = arguments(input)?;
                let (at, located) = filesystem_at(&args.path, args.image_offset, args.image_length)?;
                if let Some(paths) = args.read {
                    if args.prefix.is_some() || args.summary.is_some() {
                        return Err("read takes member paths: pass it without prefix or summary".into());
                    }
                    let outcome = crate::fs_read(&crate::FsReadQuery {
                        path: args.path,
                        at,
                        inner: args.inner.unwrap_or_default(),
                        paths,
                        offset: args.offset.unwrap_or(0),
                        limit: args.limit,
                        raw: !args.line_numbers.unwrap_or(true),
                        contains: args.contains,
                    });
                    return with_located(outcome, located);
                }
                if args.line_numbers.is_some() || args.contains.is_some() {
                    return Err("line_numbers and contains apply to read".into());
                }
                let outcome = crate::fs_list(&crate::FsListQuery {
                    path: args.path,
                    at,
                    inner: args.inner.unwrap_or_default(),
                    prefix: args.prefix,
                    offset: args.offset.unwrap_or(0),
                    limit: args.limit,
                    summary: args.summary.unwrap_or(false),
                });
                with_located(outcome, located)
            },
        },
        FileTool {
            effect: Effect::FileWrite,
            group: Group::Carve,
            name: "fs_extract",
            description: "Extract an image fs_list reads (same path/image_offset/inner), or chosen paths, into a new \
                          or empty output_dir. Refuses traversal, keeps symlinks inside, skips devices and setuid \
                          bits, caps size/count/compression ratio. Returns executables to open by path.",
            input_schema: schema::<FsExtractArgs>(),
            handler: |_, input| {
                let args: FsExtractArgs = arguments(input)?;
                let (at, located) = filesystem_at(&args.path, args.image_offset, args.image_length)?;
                let outcome = crate::fs_extract(&crate::FsExtractQuery {
                    path: args.path,
                    at,
                    inner: args.inner.unwrap_or_default(),
                    output_dir: args.output_dir,
                    paths: args.paths.unwrap_or_default(),
                    max_bytes: args.max_bytes.map(|bytes| bytes.0),
                    max_files: args.max_files,
                    max_file_bytes: args.max_file_bytes.map(|bytes| bytes.0),
                    max_ratio: args.max_ratio,
                });
                with_located(outcome, located)
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Carve,
            name: "diff_firmware",
            description: "What changed between two versions of a device update (files, filesystem images, APKs, \
                          executables, ESP flash, LZSS containers, Raw images or directories): components and \
                          files added, removed or changed, and per changed code image its functions (matched, with \
                          confidence), strings, versions, endpoints, lock mechanisms, integrity checks and capture \
                          sources. Budgeted; not_compared says what was skipped. component with list pages one \
                          part; with function, an instruction diff.",
            input_schema: schema::<DiffFirmwareArgs>(),
            handler: |packs, input| {
                if input.to_string().len() > 65_536 {
                    return Err("diff arguments exceed the input budget".into());
                }
                let args: DiffFirmwareArgs = arguments(input)?;
                let side = |path,
                            offset: Option<crate::FileOffset>,
                            length: Option<crate::FileOffset>,
                            inner: Option<Vec<String>>,
                            raw| {
                    crate::SideInput {
                        path,
                        image_offset: offset.map(|offset| offset.0),
                        image_length: length.map(|length| length.0),
                        inner: inner.unwrap_or_default(),
                        raw,
                    }
                };
                let other_raw = match (args.other_as_raw, &args.as_raw) {
                    (Some(raw), _) => Some(raw),
                    (None, Some(raw)) if raw.get("length").is_none_or(Value::is_null) => Some(raw.clone()),
                    (None, Some(_)) => {
                        return Err("other_as_raw is required when as_raw has a length: the two files differ in \
                                    size, so give each its own range"
                            .into());
                    }
                    (None, None) => None,
                };
                let query = crate::FirmwareDiffQuery {
                    old: side(args.path, args.image_offset, args.image_length, args.inner, args.as_raw),
                    new: side(
                        args.other,
                        args.other_image_offset,
                        args.other_image_length,
                        args.other_inner,
                        other_raw,
                    ),
                    component: args.component,
                    list: args.list,
                    function: args.function,
                    offset: args.offset.unwrap_or(0),
                    limit: args.limit,
                    timeout_ms: args.timeout_ms,
                    max_images: args.max_images,
                    max_bytes: None,
                };
                crate::diff_firmware(&query, std::sync::Arc::new(packs.reopened()))
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Carve,
            name: "endpoint_inventory",
            description: "Network endpoints in a binary or a firmware tree (path: file, directory, or a filesystem image \
                          read member by member; inner reaches nested images): URLs, hosts, IPs, cert pins, certificates. Noise filtered; local and package \
                          names labelled; grouped by domain and file, with string addresses, referencing functions \
                          and networking callers. Directories page by cursor.",
            input_schema: schema::<EndpointInventoryArgs>(),
            handler: |_, input| {
                let args: EndpointInventoryArgs = arguments(input)?;
                crate::endpoint_inventory(&crate::InventoryQuery {
                    path: args.path,
                    inner: args.inner,
                    at: image_at(args.image_offset, args.image_length)?,
                    cursor: args.cursor,
                    max_files: args.max_files,
                    timeout_ms: args.timeout_ms,
                    xrefs: args.xrefs,
                    decode: args.decode.unwrap_or(false),
                    kinds: args.kinds,
                    limit: args.limit,
                })
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Android,
            name: "dex_metadata",
            description: "An Android APK/AAB/JAR or DEX file, or a directory of them: package, versions and SDK levels; \
                          permissions with protection level and privacy category; components with exported state, \
                          intent filters and start_at_boot receivers; native libraries per ABI with Java_ exports; \
                          DEX files (checksums verified, counts); privacy: capture APIs invoked (microphone, camera, \
                          screen, location) with callers, permission and reached_from_boot; jni: native methods \
                          linked to exports. One page of list: classes, methods, components, permissions, \
                          native_libs, dex_files or decoded_strings (emulated decoder output with decoder, call site \
                          and inputs; prefix/package filters, offset/limit). Bytecode: dex_code.",
            input_schema: schema::<DexMetadataArgs>(),
            handler: |_, input| {
                let args: DexMetadataArgs = arguments(input)?;
                crate::dex_metadata(&crate::DexMetadataQuery {
                    path: args.path,
                    list: args.list,
                    prefix: args.prefix,
                    package: args.package,
                    offset: args.offset,
                    limit: args.limit,
                    cursor: args.cursor,
                    max_files: args.max_files,
                })
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Android,
            name: "dex_code",
            description: "Dalvik bytecode of one method in an APK or DEX file, smali style: strings, types, fields, \
                          methods, protos, call sites and method handles resolved; branch targets as :xxxx code-unit \
                          labels; switch and array payloads; try ranges with catch types. method: \
                          Lpkg/Class;->name(params)ret, pkg.Class.name or an index (an overload is refused with \
                          candidates). offset/limit or at page the instructions. view: pseudo gives \
                          structured pseudocode (locals, if/else, loops, calls; not Java).",
            input_schema: schema::<DexCodeArgs>(),
            handler: |_, input| {
                let args: DexCodeArgs = arguments(input)?;
                crate::dex_code(&crate::DexCodeQuery {
                    path: args.path,
                    method: args.method,
                    offset: args.offset,
                    limit: args.limit,
                    at: args.at,
                    view: args.view,
                })
            },
        },
        FileTool {
            effect: Effect::FileWrite,
            group: Group::Carve,
            name: "endpoint_blocklist",
            description: "Write the hosts/IPs endpoint_inventory finds under path, or given entries, as a router \
                          blocklist (hosts, dnsmasq, unbound, domains, ips) to an absolute output file. Domain or \
                          host level, allow/deny filters; local names only with include_local.",
            input_schema: schema::<EndpointBlocklistArgs>(),
            handler: |_, input| {
                let args: EndpointBlocklistArgs = arguments(input)?;
                crate::endpoint_blocklist(&crate::BlocklistQuery {
                    path: args.path,
                    entries: args.entries,
                    output: args.output,
                    format: args.format,
                    level: args.level,
                    allow: args.allow.unwrap_or_default(),
                    deny: args.deny.unwrap_or_default(),
                    include_local: args.include_local.unwrap_or(false),
                    overwrite: args.overwrite.unwrap_or(false),
                    decode: args.decode.unwrap_or(false),
                    max_files: args.max_files,
                    timeout_ms: args.timeout_ms,
                })
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Runtime,
            name: "query_debugger",
            description: "Read a stopped LLDB session through the Unix socket of an operator-started \
                rampage-query-serve: describe_session, list_modules, list_threads, list_frames (a thread's call \
                stack, each frame with its module and file address), read_registers, read_memory or \
                resolve_module_address. Read-only: nothing attaches, resumes or writes. Start with describe_session; \
                every later request needs expected_token from a previous response. Lower the page or memory size if a \
                response passes 60000 bytes.",
            input_schema: schema::<QueryDebuggerArgs>(),
            handler: |_, input| {
                let started = std::time::Instant::now();
                if input.to_string().len() > crate::MAX_DEBUGGER_REQUEST_BYTES + 1024 {
                    return Err("debugger arguments exceed the input byte limit".to_owned());
                }
                let mut args: QueryDebuggerArgs = arguments(input)?;
                let timeout = args.timeout_ms.unwrap_or(3000);
                if !(1..=30000).contains(&timeout) {
                    return Err("timeout_ms must be in 1..=30000".to_owned());
                }
                args.request.validate().map_err(|error| error_chain(&error))?;
                args.request.cap_response_budget(MAX_RESULT_CHARS);
                let deadline = started + std::time::Duration::from_millis(timeout);
                let response = crate::query_debugger(&args.socket, &args.request, deadline)
                    .map_err(|error| error_chain(&error))?;
                let output = serde_json::to_value(response).map_err(|error| error.to_string())?;
                if output.to_string().len() > MAX_RESULT_CHARS {
                    return Err("debugger result exceeds tool output limit; request a smaller page or range".to_owned());
                }
                Ok(output)
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Carve,
            name: "carve",
            description: "Scan any file (firmware, installer, dump, archive) for embedded executables and containers \
                (ELF, PE, Mach-O, zip, gzip, zlib, xz, zstd, LZMA, bzip2, LZ4, lzop, squashfs, ext, UBI, UBIFS, JFFS2, \
                CramFS, FAT, Android sparse/boot, OTA, cpio, tar, uImage, TRX, DTB, MBR, GPT, UEFI): each \
                candidate's offset, kind, header facts and estimated extent, with confidence validated or \
                magic_only. Inside ext, UBI, tar, cpio and zip only validated candidates are listed, inside \
                compressed images (squashfs, UBIFS, JFFS2, ...) only validated executables; the image's notes count \
                the rest. Inside TRX, DTB, MBR, GPT, FAT and UEFI containers all are listed, each marked. Pass an executable's offset as image_offset to analyze it in place. Nothing is extracted; only a \
                zlib stream's first 4 KiB, a uImage payload and what a header describes (for their decode_file_range \
                arguments) are decompressed. `container_records` on the first page: compressed components without a \
                magic number whose header states length, checksum or decoded size, verified. Paged with \
                offset/limit; `more` says whether another page follows; the scan stops at 4096 candidates.",
            input_schema: schema::<CarveArgs>(),
            handler: |_, input| {
                let args: CarveArgs =
                    serde_json::from_value(input).map_err(|error| format!("invalid arguments: {error}"))?;
                let page = crate::carve_page(std::path::Path::new(&args.path), args.offset, args.limit)
                    .map_err(|error| error_chain(&error))?;
                serde_json::to_value(page).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Formats,
            name: "pyinstaller_archive",
            description: "Inspect the PyInstaller CArchive appended to any file (a PyInstaller-built ELF, PE or \
                Mach-O): cookie, Python version and library, package and TOC offsets, typecode counts and the PYZ \
                header; pages TOC entries (offset/limit) with file offsets, sizes, compression and typecode meaning. \
                Returns null without the cookie magic, or archive null with rejected_candidates when none validates. \
                Read-only: use the file offsets with decode_file_range or carve.",
            input_schema: schema::<PyInstallerArchiveArgs>(),
            handler: |_, input| {
                let args: PyInstallerArchiveArgs = arguments(input)?;
                let page = crate::pyinstaller_archive(&args.path, args.offset, args.limit)
                    .map_err(|error| error_chain(&error))?;
                serde_json::to_value(page).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Formats,
            name: "wasm_module",
            description: "Summarise a core WebAssembly module in any file (project loaders take native executables \
                only): sections, counts, start function, names and producers. `list` pages imports, exports or \
                functions (signature, body offset, name). A component-model binary is reported unsupported; malformed \
                input returns what parsed with complete false. Returns null without the \\0asm magic. Not validated or \
                disassembled.",
            input_schema: schema::<WasmModuleArgs>(),
            handler: |_, input| {
                let args: WasmModuleArgs = arguments(input)?;
                let page = crate::wasm_module(&args.path, args.list, args.offset, args.limit)
                    .map_err(|error| error_chain(&error))?;
                serde_json::to_value(page).map_err(|error| error.to_string())
            },
        },
        FileTool {
            effect: Effect::None,
            group: Group::Detection,
            name: "list_packs",
            description: "List the heuristic-database packs in effect, in precedence order: every data pack loaded \
                          with --pack or RAMPAGE_PACKS (earlier ones first), then the built-in one (bundled \
                          signatures, tool and crypto-constant databases), which applies last. Each has its name, \
                          version, SPDX licence, source (provenance) and description, and each content its kind, \
                          path and status (loaded, error or unsupported) with a detail saying what loaded or why not. \
                          Takes no arguments.",
            input_schema: schema::<Nothing>(),
            handler: |packs, input| {
                serde_json::from_value::<Nothing>(input).map_err(|error| format!("invalid arguments: {error}"))?;
                serde_json::to_value(packs.listing()).map_err(|error| error.to_string())
            },
        },
    ]
}

fn raw_file_schema() -> Value {
    let mut value = schema::<crate::RawFileRequest>();
    value["properties"].as_object_mut().expect("request properties").insert("path".into(),
        serde_json::json!({ "type": "string", "description": "Explicit regular input file; no native loader is used." }));
    value["required"].as_array_mut().expect("required raw mapping fields").push(Value::String("path".into()));
    value
}

fn file_layout_schema() -> Value {
    let mut value = schema::<crate::FileLayoutRequest>();
    value["properties"].as_object_mut().expect("layout request properties").insert(
        "path".into(),
        serde_json::json!({ "type": "string", "description": "Explicit regular input file; no native loader is used." }),
    );
    value["required"] = serde_json::json!(["path"]);
    value
}

fn probe_compression_schema() -> Value {
    let mut value = schema::<crate::ProbeCompressionRequest>();
    value["properties"].as_object_mut().expect("probe request properties").insert(
        "path".into(),
        serde_json::json!({ "type": "string", "description": "Explicit regular input file; no native loader is used." }),
    );
    value["required"].as_array_mut().expect("required probe fields").push(Value::String("path".into()));
    value
}

fn sleigh_file_schema() -> Value {
    let mut schema = schema::<crate::sleigh_window::SleighWindowRequest>();
    let properties = schema["properties"].as_object_mut().expect("Sleigh request properties");
    properties.insert(
        "path".to_owned(),
        serde_json::json!({
            "type":"string", "description":"Explicit regular source file; raw bytes, not a native executable selector."
        }),
    );
    properties.get_mut("profile").expect("Sleigh profile property")["enum"] = serde_json::json!(
        rampage_decompiler::sleigh_decode::SleighDecoder::registered_profile_ids().collect::<Vec<_>>()
    );
    schema["required"].as_array_mut().expect("required Sleigh fields").push(Value::String("path".to_owned()));
    schema
}

/// Project tools that serve a Raw Project opened with [`crate::Session::open_raw`]: each returns a result or an
/// explicit typed refusal on Raw input. Clients offer the `raw` selector only on these.
pub const RAW_CAPABLE_TOOLS: [&str; 36] = [
    "binary_info",
    "list_functions",
    "disassemble",
    "function_graph",
    "xrefs",
    "search",
    "list_strings",
    "analysis_diagnostics",
    "entry_diagnostics",
    "capabilities",
    "rename",
    "set_comment",
    "annotate_batch",
    "list_annotations",
    "undo",
    "redo",
    "decompile",
    "evaluate_function",
    "check_claim",
    "import_svd",
    "peripheral_access",
    "peripheral_map",
    "list_patches",
    "patch_bytes",
    "revert_patch",
    "integrity_checks",
    "export_image",
    "identify_functions",
    "lock_mechanisms",
    "function_summary",
    "find_crypto",
    "triage",
    "triage_report",
    "find_main",
    "network_surface",
    "read_data",
];

/// The `inspect_data` tool on `session`, whose Raw projects give a `raw` call their image and their analyst names.
pub fn inspect_data(session: &crate::Session, input: Value) -> Result<Value, String> {
    // A Raw selector may list many regions and seeds; the other tools that take one set it no limit either.
    let selector = input.get("raw").map_or(0, |raw| raw.to_string().len());
    if input.to_string().len() - selector > 16_384 {
        return Err("data inspection arguments exceed the input budget".into());
    }
    let args: InspectDataArgs = arguments(input)?;
    let resolved = |error: ApiError| error_chain(&error);
    let project;
    let native;
    let (binary, address) = match &args.raw {
        Some(raw) => {
            if args.arch.is_some() || args.image_offset.is_some() || args.image_length.is_some() {
                return Err("`raw` cannot be combined with arch, image_offset or image_length: a Raw \
                            project's profile and range select the bytes; nothing was run"
                    .into());
            }
            if args.at.len() > 4096 {
                return Err("data address/name exceeds input budget".into());
            }
            project =
                session.open_raw_image(&args.path, raw).map_err(|error| format!("`raw`: {}", error_chain(&error)))?;
            (&project.binary, project.resolve(&args.at).map_err(resolved)?)
        }
        None => {
            let arch = args.arch.map(|arch| arch.parse::<rampage_arch::Arch>()).transpose()?;
            let image = match (args.image_offset, args.image_length) {
                (Some(offset), length) => Some(rampage_loaders::ImageAt::new(offset.0, length.map(|length| length.0))),
                (None, Some(_)) => return Err("image_length requires image_offset".into()),
                (None, None) => None,
            };
            native = rampage_loaders::Binary::open_image_metadata(&args.path, image, arch)
                .map_err(|error| error_chain(&ApiError::Load { path: args.path, source: error }))?;
            let address = crate::resolve_data_address(&native, &args.at).map_err(resolved)?;
            (&native, address)
        }
    };
    // A size past the cap reads the cap, and a word width other than 4 or 8 the pointer width; the
    // result says what was asked for.
    let requested = args.size.unwrap_or(128);
    let size = requested.min(crate::MAX_DATA_BYTES);
    let word_size = args.word_size.filter(|width| matches!(width, 4 | 8));
    let report = crate::inspect_native_data(binary, &crate::DataQuery { address, size, word_size })
        .map_err(|error| error_chain(&error))?;
    let zero_fill = report.spans.iter().any(|span| span.status == crate::DataStatus::ZeroFill);
    let initialised = report
        .spans
        .iter()
        .any(|span| span.status == crate::DataStatus::Stored && span.permissions.is_some_and(|perms| perms.write));
    let value = serde_json::to_value(report).map_err(|error| error.to_string())?;
    let mut value =
        project_tool_view(value, ToolViewKind::InspectData, args.view).map_err(|error| error_chain(&error))?;
    if size < requested {
        value["truncated"] = serde_json::json!(true);
        value["requested_size"] = serde_json::json!(requested);
    }
    if let Some(width) = args.word_size.filter(|_| word_size.is_none()) {
        value["requested_word_size"] = serde_json::json!(width);
    }
    if zero_fill {
        value["zero_fill_note"] = serde_json::json!(format!(
            "zero-fill (.bss) bytes hold nothing until the program writes them: read_data at {address:#x} \
             names the functions that store there and the constants they store"
        ));
    } else if initialised && let Some(note) = loader_filled_note(binary, address, address.saturating_add(size as u64)) {
        value["initial_value_note"] = Value::from(note);
    } else if initialised {
        value["initial_value_note"] = serde_json::json!(format!(
            "writable data stored in the file: these are its initial values, which the program may \
             change; read_data at {address:#x} names the stores the analysis records there"
        ));
    }
    Ok(value)
}

/// File tools that take a `raw` selector in place of their native-image arguments, run in the session for it (see
/// [`inspect_data`]).
pub const RAW_CAPABLE_FILE_TOOLS: [&str; 1] = ["inspect_data"];

/// Whether the tool `name` accepts a Raw Project selector.
pub fn raw_capable(name: &str) -> bool {
    RAW_CAPABLE_FILE_TOOLS.contains(&name) || RAW_CAPABLE_TOOLS.contains(&name)
}

/// JSON schema of the `raw` selector object MCP and CLI add to raw-capable tools in place of a native binary.
pub fn raw_selector_schema() -> Value {
    let mut value = schema::<crate::RawProjectRequest>();
    let definitions = value.as_object_mut().and_then(|object| object.remove("$defs")).unwrap_or_default();
    inline_definitions(&mut value, &definitions);
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "description".to_owned(),
            Value::String(
                "Open the explicit regular-file range as an ordinary Raw Project with an asserted closed profile. \
                 offset/length are original-file bytes; base_address, entry and seeds are internal code-space BYTE \
                 coordinates, even for word-addressed processors. The mapping is an analyst assertion, not header \
                 admission. Annotations are memory-only for this session and interpretation; no sidecars."
                    .to_owned(),
            ),
        );
    }
    value
}

/// Replaces each local `#/$defs/<name>` reference with its definition, keeping sibling keywords such as
/// descriptions, so the schema can be embedded inside another tool's input schema.
fn inline_definitions(value: &mut Value, definitions: &Value) {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get("$ref")
                && let Some(Value::Object(definition)) =
                    reference.strip_prefix("#/$defs/").and_then(|name| definitions.get(name))
            {
                let definition = definition.clone();
                object.remove("$ref");
                for (key, entry) in definition {
                    object.entry(key).or_insert(entry);
                }
            }
            object.values_mut().for_each(|entry| inline_definitions(entry, definitions));
        }
        Value::Array(entries) => entries.iter_mut().for_each(|entry| inline_definitions(entry, definitions)),
        _ => {}
    }
}

pub fn parse_sleigh_window_request(bytes: &[u8]) -> Result<crate::sleigh_window::SleighWindowRequest, ApiError> {
    if bytes.len() > MAX_SLEIGH_REQUEST_BYTES {
        return Err(ApiError::Invalid("Sleigh request exceeds 1 MiB".to_owned()));
    }
    serde_json::from_slice(bytes).map_err(|error| ApiError::Invalid(format!("invalid Sleigh request: {error}")))
}

/// Checked bounded regular-file request input, without any executable admission or annotation handling.
pub fn read_sleigh_window_request(
    path: &std::path::Path,
) -> Result<crate::sleigh_window::SleighWindowRequest, ApiError> {
    let size = crate::range_source::RangeSource::open(path, 0, 0)?.size();
    if size > MAX_SLEIGH_REQUEST_BYTES as u64 {
        return Err(ApiError::Invalid("Sleigh request exceeds 1 MiB".to_owned()));
    }
    let source = crate::range_source::RangeSource::open(path, 0, size as usize)?;
    if source.size() != size {
        return Err(ApiError::Unavailable("Sleigh request size changed while opening".to_owned()));
    }
    let bytes = source.read()?;
    source.revalidate()?;
    parse_sleigh_window_request(&bytes)
}

fn check_sleigh_input_budget(input: &impl Serialize) -> Result<(), String> {
    #[derive(Default)]
    struct Counter {
        written: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_SLEIGH_REQUEST_BYTES.saturating_sub(self.written) {
                return Err(std::io::Error::other("Sleigh request exceeds 1 MiB"));
            }
            self.written += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Counter::default(), input).map_err(|_| "Sleigh request exceeds 1 MiB".to_owned())
}

// No arguments; a plain comment so the schema carries no description.
#[derive(serde::Deserialize, JsonSchema)]
pub struct Nothing {}

#[derive(serde::Deserialize, JsonSchema)]
pub struct At {
    /// An address (`0x401000`) or a name: symbol, export, import, user name, or `sub_<hex>`.
    pub at: String,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ViewArgs {
    /// full (default) or summary (row lists as counts); code is unsupported here.
    #[serde(default)]
    view: ToolView,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FunctionGraphArgs {
    /// Numeric address string or existing symbol, import, export, analyst or sub_<hex> name.
    at: String,
    #[serde(default)]
    view: ToolView,
    /// summary/code views: first block of a fitted page (the previous page's blocks_next_offset).
    #[serde(default)]
    block_offset: usize,
    /// 1-64: transitive callees and imports instead of the graph; no view/block_offset.
    reach_depth: Option<u32>,
    /// reach page start (functions_next_offset).
    offset: Option<usize>,
    /// reach page size (100); 0: import summary only.
    limit: Option<usize>,
    /// reach via this's vtable: all, own_class, none or a vtable.
    r#virtual: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct FunctionSummaryArgs {
    /// Numeric address string or existing symbol, import, export, analyst or sub_<hex> name.
    at: String,
    view: Option<ToolView>,
    /// summary/code views: first graph block of a fitted page (the previous page's graph.blocks_next_offset).
    #[serde(default)]
    block_offset: usize,
    /// First reference row (references_next_offset; in a view items_next_offset).
    #[serde(default)]
    reference_offset: usize,
    /// First callee (calls_next_offset; in a view callees_next_offset).
    #[serde(default)]
    callee_offset: usize,
}

#[derive(serde::Deserialize, JsonSchema)]
struct ViewedDisassembleArgs {
    #[serde(flatten)]
    listing: DisassembleArgs,
    #[serde(default)]
    view: ToolView,
}

#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnotationBatchArgs {
    /// Atomic checked operations. Every value is required; null explicitly clears the selected annotation.
    #[schemars(length(max = 1000))]
    pub entries: Vec<crate::AnnotationBatchEntry>,
}

pub fn parse_annotation_batch_request(bytes: &[u8]) -> Result<AnnotationBatchArgs, ApiError> {
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(ApiError::Invalid("annotation batch JSON request exceeds 8 MiB".to_owned()));
    }
    serde_json::from_slice(bytes).map_err(|error| ApiError::Invalid(format!("invalid annotation batch: {error}")))
}

/// Checked regular-file input on platforms with RangeSource; inline JSON is available on other platforms.
pub fn read_annotation_batch_request(path: &std::path::Path) -> Result<AnnotationBatchArgs, ApiError> {
    let size = crate::range_source::RangeSource::open(path, 0, 0)?.size();
    if size > 8 * 1024 * 1024 {
        return Err(ApiError::Invalid("annotation batch JSON request exceeds 8 MiB".to_owned()));
    }
    let source = crate::range_source::RangeSource::open(path, 0, size as usize)?;
    if source.size() != size {
        return Err(ApiError::Unavailable("annotation batch request size changed while opening".to_owned()));
    }
    let bytes = source.read()?;
    source.revalidate()?;
    parse_annotation_batch_request(&bytes)
}

/// Builds the full transport receipt under the core transaction lock, before publication.
/// Reserve space for the existing conservative post-commit refresh envelope used by bound assistants.
pub fn annotation_batch_page(project: &Project, entries: &[crate::AnnotationBatchEntry]) -> Result<Value, ApiError> {
    let mut receipt = None;
    project.batch_annotations_with_preflight(entries, |planned| {
        let value = serde_json::to_value(planned).map_err(|error| ApiError::Invalid(error.to_string()))?;
        if value.to_string().len() > MAX_RESULT_CHARS - 4096 {
            return Err(ApiError::Invalid(
                "complete batch receipt exceeds its reserved 60000-byte transport budget; \
                 split the batch; no edits persisted"
                    .to_owned(),
            ));
        }
        receipt = Some(value);
        Ok(())
    })?;
    Ok(receipt.expect("core checks complete batch receipt before publication"))
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(untagged)]
enum DecompileAt {
    One(String),
    Several(Vec<String>),
}

#[derive(serde::Deserialize, JsonSchema)]
struct DecompileToolArgs {
    /// Address or name (of its containing function), or a list of up to 16.
    at: DecompileAt,
    /// Assert this exact entry (local context only).
    #[serde(default)]
    exact_entry: bool,
    /// Decompile inside code judged encrypted or packed (refused by default), with a warning.
    #[serde(default)]
    explore_encrypted: bool,
    /// code (default: C and diagnostics), full (adds the token array) or summary (no C text).
    #[serde(default)]
    view: Option<DecompileView>,
    /// With view=code: the 0-based page of C too long for one result.
    page: Option<usize>,
    /// false: no local declarations in the C.
    declarations: Option<bool>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InspectDataArgs {
    /// Explicit native-image file; no annotation sidecar or dependency is opened.
    path: std::path::PathBuf,
    /// Architecture slice of a universal Mach-O image.
    arch: Option<String>,
    /// Embedded image's file offset; a universal image uses its fat-header offset.
    image_offset: Option<crate::FileOffset>,
    /// With image_offset, the embedded image's length in bytes.
    image_length: Option<crate::FileOffset>,
    /// Image address or existing name, not a runtime address or file offset.
    at: String,
    /// Bytes to inspect (default 128, 1..=1024; more reads 1024). Output budgets may require a smaller range.
    #[schemars(range(min = 1))]
    size: Option<usize>,
    /// Word width in bytes, 4 or 8; omitted (or another width) uses the image architecture's pointer width.
    word_size: Option<u8>,
    #[serde(default)]
    view: ToolView,
    /// Read the bytes of a headerless Raw image as the other Raw-capable tools map it, in place of a native image.
    raw: Option<crate::RawProjectRequest>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DecodeFileArgs {
    /// Regular source file; no executable header is needed.
    path: std::path::PathBuf,
    /// Decoder to use; nothing is guessed.
    codec: crate::ContentCodec,
    /// Every variant parameter: required for codec lzss, refused for the others.
    lzss: Option<crate::LzssParameters>,
    #[serde(default)]
    #[schemars(schema_with = "sysex_schema")]
    sysex: Option<crate::SysexParameters>,
    /// Original-file byte offset of the encoded stream.
    offset: crate::FileOffset,
    /// Encoded bytes, 1..=8388608.
    length: crate::FileOffset,
    /// Decoded size to stop at, 1..=16777216 bytes.
    expected_output_size: crate::FileOffset,
    /// Ring write start for ring_position offsets; default 4078 (0xfee) for lzss-4k, else 0.
    initial_write_offset: Option<u16>,
    /// Ring fill byte; default 0.
    dictionary_fill: Option<u8>,
    /// Decode deadline in ms (default 3000, at most 10000).
    timeout_ms: Option<u64>,
    /// Preview start in the decoded output; default 0.
    preview_offset: Option<crate::FileOffset>,
    /// Preview bytes, 0..1024 (default 256; 0 for hashes only).
    preview_size: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct WriteDecodedArgs {
    /// Regular source file; no executable header is needed.
    path: std::path::PathBuf,
    /// Decoder to use; nothing is guessed.
    codec: crate::ContentCodec,
    /// Every variant parameter: required for codec lzss, refused for the others.
    lzss: Option<crate::LzssParameters>,
    #[serde(default)]
    #[schemars(schema_with = "sysex_schema")]
    sysex: Option<crate::SysexParameters>,
    /// Original-file byte offset of the encoded stream.
    offset: crate::FileOffset,
    /// Encoded bytes, 1..=8388608.
    length: crate::FileOffset,
    /// Decoded size to stop at, 1..=16777216 bytes.
    expected_output_size: crate::FileOffset,
    /// Ring write start for ring_position offsets; default 4078 (0xfee) for lzss-4k, else 0.
    initial_write_offset: Option<u16>,
    /// Ring fill byte; default 0.
    dictionary_fill: Option<u8>,
    /// Decode deadline in ms (default 3000, at most 10000).
    timeout_ms: Option<u64>,
    /// Absolute path of the new file: its directory must exist and be named by its canonical path (no symlink in
    /// it), and no file of that name may exist.
    output_path: std::path::PathBuf,
}

/// The `sysex` argument's schema: an object, its fields left to file_layout's hint and docs/decoding.md (a full
/// schema would cost the core catalog several hundred bytes).
fn sysex_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": ["object", "null"]
    })
}

/// The decode parameters decode_file_range and write_decoded_range share.
struct DecodeSource {
    codec: crate::ContentCodec,
    lzss: Option<crate::LzssParameters>,
    sysex: Option<crate::SysexParameters>,
    offset: crate::FileOffset,
    length: crate::FileOffset,
    expected_output_size: crate::FileOffset,
    initial_write_offset: Option<u16>,
    dictionary_fill: Option<u8>,
    timeout_ms: Option<u64>,
}

impl DecodeSource {
    /// The provider request, without a preview.
    fn request(&self) -> Result<crate::DecodeFileRequest, String> {
        Ok(crate::DecodeFileRequest {
            codec: self.codec,
            lzss: self.lzss,
            sysex: self.sysex.clone(),
            offset: self.offset.0,
            length: usize::try_from(self.length.0).map_err(|_| "decode length exceeds host width")?,
            expected_output_size: usize::try_from(self.expected_output_size.0)
                .map_err(|_| "decoded length exceeds host width")?,
            initial_write_offset: self
                .initial_write_offset
                .unwrap_or_else(|| crate::default_initial_write_offset(self.codec)),
            dictionary_fill: self.dictionary_fill.unwrap_or(0),
            // A deadline past the cap is the cap.
            timeout_ms: self.timeout_ms.unwrap_or(3000).min(MAX_DECODE_TIMEOUT_MS),
            preview_offset: 0,
            preview_size: 0,
        })
    }

    /// The arguments as a Raw selector's `decode` repeats them: the caller's optional ones only when given.
    fn arguments(&self, request: &crate::DecodeFileRequest) -> crate::DecodeArguments {
        crate::DecodeArguments {
            codec: request.codec,
            offset: request.offset,
            length: request.length as u64,
            expected_output_size: request.expected_output_size,
            initial_write_offset: self.initial_write_offset,
            dictionary_fill: self.dictionary_fill,
            lzss: request.lzss,
            timeout_ms: self.timeout_ms.filter(|&timeout| timeout != 3000),
        }
    }
}

impl DecodeFileArgs {
    fn source(&self) -> DecodeSource {
        DecodeSource {
            codec: self.codec,
            lzss: self.lzss,
            sysex: self.sysex.clone(),
            offset: self.offset,
            length: self.length,
            expected_output_size: self.expected_output_size,
            initial_write_offset: self.initial_write_offset,
            dictionary_fill: self.dictionary_fill,
            timeout_ms: self.timeout_ms,
        }
    }
}

impl WriteDecodedArgs {
    fn source(&self) -> DecodeSource {
        DecodeSource {
            codec: self.codec,
            lzss: self.lzss,
            sysex: self.sysex.clone(),
            offset: self.offset,
            length: self.length,
            expected_output_size: self.expected_output_size,
            initial_write_offset: self.initial_write_offset,
            dictionary_fill: self.dictionary_fill,
            timeout_ms: self.timeout_ms,
        }
    }
}

type DecompileView = ToolView;

#[derive(serde::Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum VariableStorageKindInput {
    Processor,
    Spacebase,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct VariableUseRangeInput {
    space: String,
    /// Inclusive definition/use selector offset in this space, not a variable live range.
    start: crate::FileOffset,
    end: crate::FileOffset,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct VariableStorageInput {
    kind: VariableStorageKindInput,
    space: String,
    /// Address-space offset, not file offset or necessarily a VA; copy returned stack offsets exactly.
    address: crate::FileOffset,
    /// Whole mapping size in bytes. Retypes must have this same native size.
    size: crate::FileOffset,
    use_ranges: Vec<VariableUseRangeInput>,
}

impl VariableStorageInput {
    fn native(self) -> Result<rampage_decompiler::VariableStorage, ApiError> {
        Ok(rampage_decompiler::VariableStorage {
            kind: match self.kind {
                VariableStorageKindInput::Processor => rampage_decompiler::results::StorageKind::Processor,
                VariableStorageKindInput::Spacebase => rampage_decompiler::results::StorageKind::Spacebase,
            },
            space: self.space,
            address: self.address.0,
            size: u32::try_from(self.size.0).map_err(|_| ApiError::Invalid("storage size exceeds 32 bits".into()))?,
            use_ranges: self
                .use_ranges
                .into_iter()
                .map(|range| rampage_decompiler::results::StorageUseRange {
                    space: range.space,
                    start: range.start.0,
                    end: range.end.0,
                })
                .collect(),
        })
    }
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EditVariableArgs {
    /// Function address or name. Select exactly one current display name or complete returned storage object.
    at: String,
    variable: Option<String>,
    storage: Option<VariableStorageInput>,
    /// New local/parameter identifier; changes are persisted by storage, not by generated display name.
    name: Option<String>,
    /// Abstract sized scalar/pointer type, for example struct PhaseState *. Declare named types with set_types.
    data_type: Option<String>,
    #[serde(default)]
    clear_name: bool,
    #[serde(default)]
    clear_type: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DeclareTypesArgs {
    /// Bounded C type declarations. No function bodies, object definitions or external preprocessor execution.
    declarations: Option<String>,
    /// Inline C header text; comments and supported bundled includes/pack pragmas are handled without file access.
    header: Option<String>,
    /// Bundled minimal header profiles: c, posix-linux, win32. Profiles are explicit ABI assertions, not discovery.
    #[serde(default)]
    profiles: Vec<String>,
    /// Packing cap for user declarations/header units: 1, 2, 4, 8 or 16. Bundled profiles retain their fixed ABI.
    packing: Option<u32>,
    /// Replace existing project declaration units. Dependent types, signatures and locals must remain valid.
    #[serde(default)]
    replace: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TypeNameArgs {
    /// Exact named type or alias. Named type inspection uses the target's native data organization.
    name: String,
    /// `auto` (default): the project type library, else embedded DWARF, else (Go binaries) Go runtime type
    /// metadata, when the earlier source has no such name or a member/byte_offset/depth is given. `library`,
    /// `dwarf` or `go` pick one. Go names: `restic.Snapshot`, `*restic.Node`, or the package-path-qualified
    /// `github.com/restic/restic/internal/restic.Snapshot`.
    source: Option<TypeSource>,
    /// DWARF/Go: a dotted member path such as `init.busy` or `aDb[1].pBt`; returns its offset from the start of
    /// the type, size and type.
    member: Option<String>,
    /// DWARF/Go: a byte offset (number or "0x80") into the type; returns the innermost member covering it.
    byte_offset: Option<OffsetArg>,
    /// DWARF/Go: levels of by-value struct/union members to expand inline (0-4, default 0).
    depth: Option<usize>,
    /// DWARF/Go: first member (or enumerator) of the page.
    offset: Option<usize>,
    /// DWARF/Go: members per page (default 128, or 0 when member/byte_offset is given; at most 512).
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TypeSource {
    Auto,
    Library,
    Dwarf,
    Go,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(untagged)]
enum OffsetArg {
    Number(u64),
    Text(String),
}

impl OffsetArg {
    fn value(&self) -> Result<u64, ApiError> {
        match self {
            OffsetArg::Number(value) => Ok(*value),
            OffsetArg::Text(text) => {
                // Some clients send the JSON string already quoted ("\"0x80\""); accept one layer of quotes.
                let text = text.trim();
                let text = text.strip_prefix('"').and_then(|text| text.strip_suffix('"')).unwrap_or(text).trim();
                match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => text.parse(),
                }
                .map_err(|_| ApiError::Invalid(format!("byte_offset {text:?} is not a number")))
            }
        }
    }
}

fn get_type(project: &crate::Project, args: TypeNameArgs) -> Result<Value, ApiError> {
    let source = args.source.unwrap_or(TypeSource::Auto);
    let dwarf_only = args.member.is_some()
        || args.byte_offset.is_some()
        || args.depth.is_some()
        || args.offset.is_some()
        || args.limit.is_some();
    if source == TypeSource::Library && dwarf_only {
        return Err(ApiError::Invalid(
            "member, byte_offset, depth, offset and limit read DWARF or Go metadata; omit source".into(),
        ));
    }
    let selecting = args.member.is_some() || args.byte_offset.is_some();
    let byte_offset = args.byte_offset.as_ref().map(OffsetArg::value).transpose()?;
    let go_request = rampage_loaders::gotypes::GoTypeRequest {
        name: args.name.clone(),
        member: args.member.clone(),
        byte_offset,
        depth: args.depth.unwrap_or(0),
        offset: args.offset.unwrap_or(0),
        limit: args.limit.unwrap_or(if selecting { 0 } else { 128 }),
    };
    if source == TypeSource::Go {
        return type_library_view(&project.go_type_layout(&go_request)?);
    }
    let library_error = if source == TypeSource::Dwarf || dwarf_only {
        None
    } else {
        match project.get_type(&args.name) {
            Ok(entry) => return type_library_view(&entry),
            Err(ApiError::NotFound(_)) if source == TypeSource::Auto => {
                Some(format!("the project type library has no type named {:?}", args.name))
            }
            Err(error) => return Err(error),
        }
    };
    let request = rampage_loaders::debug::DwarfTypeRequest {
        name: args.name,
        member: args.member,
        byte_offset,
        depth: go_request.depth,
        offset: go_request.offset,
        limit: go_request.limit,
    };
    let dwarf = match project.dwarf_type_layout(&request) {
        Ok(lookup) => return type_library_view(&lookup),
        Err(ApiError::NotFound(dwarf)) => dwarf,
        Err(error) => return Err(error),
    };
    let mut missing: Vec<String> = library_error.into_iter().chain([dwarf]).collect();
    if source == TypeSource::Auto && project.binary.go_table.is_some() {
        match project.go_type_layout(&go_request) {
            Ok(lookup) => return type_library_view(&lookup),
            Err(ApiError::NotFound(go)) => missing.push(go),
            // Entries matched but none decoded (or the selection failed): keep the chain of sources tried.
            Err(ApiError::Invalid(go)) => missing.push(format!("Go runtime metadata: {go}")),
            Err(error) => return Err(error),
        }
    }
    Err(ApiError::NotFound(format!(
        "{}. Next: list_types (contains=...) to browse names, or declare_types to define the type",
        missing.join("; ")
    )))
}

/// One member of a named type from embedded DWARF or Go type metadata, as get_type selects it.
pub(crate) fn type_member(project: &crate::Project, name: &str, member: &str) -> Result<Value, ApiError> {
    get_type(
        project,
        TypeNameArgs {
            name: name.to_owned(),
            source: None,
            member: Some(member.to_owned()),
            byte_offset: None,
            depth: None,
            offset: None,
            limit: None,
        },
    )
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DeleteTypeArgs {
    name: String,
    /// Explicitly remove every name in the inspected declaration group; outside dependencies still refuse.
    #[serde(default)]
    definition_group: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum DataEncodingInput {
    Utf8,
    Utf16Le,
    Utf16Be,
    Ascii,
}

impl DataEncodingInput {
    fn native(self) -> crate::annotations::DataStringEncoding {
        use crate::annotations::DataStringEncoding;
        match self {
            Self::Utf8 => DataStringEncoding::Utf8,
            Self::Utf16Le => DataStringEncoding::Utf16Le,
            Self::Utf16Be => DataStringEncoding::Utf16Be,
            Self::Ascii => DataStringEncoding::Ascii,
        }
    }
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ApplyDataTypeArgs {
    at: String,
    /// Exact native/library type name. Count declares an array of this complete element type.
    type_name: Option<String>,
    count: Option<u32>,
    /// Explicit string decoding, not an inference from a char array; original bytes are preserved.
    encoding: Option<DataEncodingInput>,
    byte_length: Option<u32>,
    #[serde(default)]
    clear: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ApplyOperandTypeArgs {
    at: String,
    /// Zero-based decoded explicit operand index; unsupported or stale selections are refused.
    operand: u8,
    type_name: Option<String>,
    #[serde(default)]
    clear: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadDataArgs {
    at: String,
    /// Bounded byte window. Missing/zero-fill bytes are not fabricated as stored zeros.
    size: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct FunctionFrameArgs {
    at: String,
    offset: Option<usize>,
    limit: Option<usize>,
    /// Include available static stack-tracker evidence; unknown coordinates are never silently merged.
    include_tracker: Option<bool>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PropagateTypesArgs {
    at: String,
    /// Preview by default. Applying stores separate lower-priority hints, never analyst type overrides.
    #[serde(default)]
    apply: bool,
    max_functions: Option<usize>,
    max_candidates: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ImportSvdArgs {
    /// The .svd file.
    svd: String,
    /// Store the map; omit to preview.
    #[serde(default)]
    apply: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LockMechanismsArgs {
    /// Only this category: signature_verification, mac_verification, challenge_response, device_binding,
    /// anti_rollback, debug_lock or feature_lock.
    category: Option<String>,
    offset: Option<usize>,
    /// Mechanisms per page (default 10, at most 50).
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PeripheralAccessArgs {
    /// A peripheral (name or address) whose registers to list; omit to list peripherals.
    peripheral: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PeripheralMapArgs {
    /// Only accesses made in this function (address or name).
    function: Option<String>,
    /// Only accesses at or above this address.
    start: Option<String>,
    /// Only accesses below this address.
    end: Option<String>,
    /// Rows per function instead of per peripheral block.
    #[serde(default)]
    by_function: bool,
    /// A function (Reset for boot order): per call it makes, in call order, the blocks the callee and its calls reach.
    from: Option<String>,
    /// The Cortex-M vector table instead: every slot with handler and function, the shared default handler, handlers
    /// grouped by target (limit default 100).
    #[serde(default)]
    vectors: bool,
    offset: Option<usize>,
    /// Rows per page (default 16, at most 1000).
    limit: Option<usize>,
}

/// One page of a type import, cut to the types that fit; `next_offset` continues after them.
fn debug_types_view(result: &crate::DebugTypesImport) -> Result<Value, ApiError> {
    let mut value = serde_json::to_value(result).map_err(|error| ApiError::Invalid(error.to_string()))?;
    let mut excess = value.to_string().len().saturating_sub(MAX_RESULT_CHARS - 64);
    if excess > 0
        && let Some(details) = value["details"].as_array_mut()
    {
        while excess > 0
            && details.len() > 1
            && let Some(cut) = details.pop()
        {
            excess = excess.saturating_sub(cut.to_string().len() + 1);
        }
        let next = result.offset + details.len();
        value["next_offset"] = Value::from(next);
    }
    data_typing_view(&value)
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ImportDebugTypesArgs {
    /// Explicit identity-matched PDB path; omit for embedded DWARF. No recorded path or sidecar is followed.
    pdb: Option<String>,
    /// DWARF types to import by full name (`ns::Name`), with what they use; omit for all, or as many as fit.
    #[serde(default)]
    types: Vec<String>,
    /// Apply the complete reviewed library/signature batch. Preview is read-only.
    #[serde(default)]
    apply: bool,
    /// Whole-plan review hash from a fresh preview; page boundaries do not limit approval or writes.
    review_sha256: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

/// Runtime writers listed on a read of zero-fill bytes.
const MAX_LISTED_RUNTIME_WRITERS: usize = 32;

/// Adds to a read of zero-fill bytes the stores that fill them at run time: each zero-fill span of the window
/// (`[start, end)`, in address order) is queried on its own, so stored bytes between them are never counted.
fn runtime_writers_view(project: &Project, value: &mut Value, spans: &[(u64, u64)]) -> Result<(), ApiError> {
    let (Some(&(first, _)), Some(&(_, last))) = (spans.first(), spans.last()) else { return Ok(()) };
    let mut writers = Vec::new();
    let mut more = false;
    for &(start, end) in spans {
        let (found, cut) = project.runtime_writers(start, end)?;
        writers.extend(found);
        more |= cut;
    }
    let total = writers.len();
    let listed: Vec<_> = writers.into_iter().take(MAX_LISTED_RUNTIME_WRITERS).collect();
    value["runtime_writers"] = serde_json::to_value(&listed).map_err(|error| ApiError::Invalid(error.to_string()))?;
    value["runtime_writers_note"] = Value::from(if total == 0 {
        format!(
            "these bytes are zero-fill (.bss): the image holds nothing there, and no store the analysis records \
             writes them; xrefs to={first:#x} lists every reference"
        )
    } else {
        format!(
            "these bytes are zero-fill (.bss): the program fills them at run time. {total} store{} the analysis \
             records write{} zero-fill bytes in {first:#x}..{last:#x}{}; value is the constant stored when the \
             store's block fixes it",
            if total == 1 { "" } else { "s" },
            if total == 1 { "s" } else { "" },
            if total > listed.len() || more { " (the list is cut; xrefs to= gives every reference)" } else { "" }
        )
    });
    Ok(())
}

/// Sections the loader writes before the program runs (relocated pointers, import slots, constructor lists).
const LOADER_FILLED_SECTIONS: &[&str] = &[
    ".got",
    ".got.plt",
    ".plt.got",
    ".data.rel.ro",
    ".data.rel",
    ".init_array",
    ".fini_array",
    ".preinit_array",
    ".ctors",
    ".dtors",
    ".dynamic",
    ".idata",
    "__got",
    "__la_symbol_ptr",
    "__nl_symbol_ptr",
    "__mod_init_func",
    "__auth_got",
    "__const",
];

/// When `first..last` lies in a section the loader fills (relocations, imports), what its file bytes are: not the
/// values the program reads, so no "initial value" note applies.
fn loader_filled_note(binary: &rampage_loaders::Binary, first: u64, last: u64) -> Option<String> {
    let section = binary.sections.iter().find(|section| {
        section.address < last
            && first < section.address.saturating_add(section.size)
            && LOADER_FILLED_SECTIONS.iter().any(|name| {
                section.name == *name || section.name.strip_prefix(name).is_some_and(|rest| rest.starts_with('.'))
            })
    })?;
    // Only writable spans reach here, so a Mach-O __const is the relocated __DATA one, not __TEXT's.
    Some(format!(
        "{} is filled in by the loader (relocated pointers, import slots): the file holds link-time values or \
         placeholders, not what the program reads; xrefs from={first:#x} names the targets the analysis resolves",
        section.name
    ))
}

/// Adds to a read of initialised writable data (stored in the file) that its bytes are the file's initial values,
/// with the stores the analysis records into them, when there are any: a global read through a literal otherwise
/// looked constant.
fn initial_values_view(project: &Project, value: &mut Value, spans: &[(u64, u64)]) -> Result<(), ApiError> {
    let (Some(&(first, _)), Some(&(_, last))) = (spans.first(), spans.last()) else { return Ok(()) };
    if let Some(note) = loader_filled_note(&project.binary, first, last) {
        value["initial_value_note"] = Value::from(note);
        return Ok(());
    }
    let mut writers = Vec::new();
    let mut more = false;
    for &(start, end) in spans {
        let (found, cut) = project.runtime_writers(start, end)?;
        writers.extend(found);
        more |= cut;
    }
    let total = writers.len();
    let listed: Vec<_> = writers.into_iter().take(MAX_LISTED_RUNTIME_WRITERS).collect();
    if total > 0 {
        value["runtime_writers"] =
            serde_json::to_value(&listed).map_err(|error| ApiError::Invalid(error.to_string()))?;
    }
    value["initial_value_note"] = Value::from(if total == 0 {
        format!(
            "writable data stored in the file: the values shown are its initial values, and no store the analysis \
             records writes {first:#x}..{last:#x} (a store through a computed pointer is not seen; xrefs to={first:#x} \
             lists every reference)"
        )
    } else {
        format!(
            "writable data stored in the file: the values shown are its initial values. {total} store{} the \
             analysis records write{} {first:#x}..{last:#x} at run time{}; value is the constant stored when the \
             store's block fixes it",
            if total == 1 { "" } else { "s" },
            if total == 1 { "s" } else { "" },
            if total > listed.len() || more { " (the list is cut; xrefs to= gives every reference)" } else { "" }
        )
    });
    Ok(())
}

pub(crate) fn data_typing_view(result: &impl Serialize) -> Result<Value, ApiError> {
    let value = serde_json::to_value(result).map_err(|error| ApiError::Invalid(error.to_string()))?;
    if value.to_string().len() > MAX_RESULT_CHARS {
        return Err(ApiError::Invalid(
            "data/operand typing result exceeds the JSON budget; no edit was persisted".into(),
        ));
    }
    Ok(value)
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListTypesArgs {
    /// Case-sensitive substring of the native type name (Go: of the qualified or runtime name).
    contains: Option<String>,
    /// `auto` (default): the project type library, or Go runtime types when the library has none and the binary
    /// is Go. `library` or `go` pick one.
    source: Option<ListTypeSource>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ListTypeSource {
    Auto,
    Library,
    Go,
}

fn list_types(project: &crate::Project, args: ListTypesArgs) -> Result<Value, ApiError> {
    let (contains, offset) = (args.contains.as_deref(), args.offset.unwrap_or(0));
    let limit = page_limit(args.limit).unwrap_or(DEFAULT_PAGE);
    let source = args.source.unwrap_or(ListTypeSource::Auto);
    if source != ListTypeSource::Go {
        let page = project.list_types(contains, offset, limit)?;
        if source == ListTypeSource::Library || page.total > 0 || project.binary.go_table.is_none() {
            return type_library_view(&page);
        }
        if contains.is_some() && project.list_types(None, 0, 1)?.total > 0 {
            return type_library_view(&page);
        }
        // Auto falls back to Go only when the Go index builds; an unsupported or unreadable Go image keeps the
        // (empty) library page rather than turning a listing into an error.
        if project.go_types().is_err() {
            return type_library_view(&page);
        }
    }
    type_library_view(&project.list_go_types(contains, offset, limit)?)
}

fn type_library_view(result: &impl Serialize) -> Result<Value, ApiError> {
    let value = serde_json::to_value(result).map_err(|error| ApiError::Invalid(error.to_string()))?;
    if value.to_string().len() > MAX_RESULT_CHARS {
        return Err(ApiError::Invalid("type-library result exceeds the JSON budget; no edit was persisted".into()));
    }
    Ok(value)
}

fn variable_edit_view(result: &crate::VariableEditResult) -> Result<Value, ApiError> {
    let decompilation =
        serde_json::to_value(&result.decompilation).map_err(|error| ApiError::Invalid(error.to_string()))?;
    let value = serde_json::json!({
        "address":format!("{:#x}",result.address), "storage":result.storage,
        "edits":result.edits.iter().map(|edit| serde_json::json!({"field":edit.field,"changed":edit.changed}))
            .collect::<Vec<_>>(),
        "decompilation":decompilation_view(decompilation,DecompileView::Code)?,
        "omitted_details":["per-function annotation collection values; inspect the annotation log for replay history"],
    });
    if value.to_string().len() > MAX_RESULT_CHARS {
        return Err(ApiError::Invalid("variable edit result exceeds the JSON budget; no edit was persisted".into()));
    }
    Ok(value)
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EntryDiagnosticsArgs {
    /// One exact address/name; omitted samples at most 64 metadata-declared addresses.
    at: Option<String>,
    /// Entries to skip; does not change the bounded sampling work.
    offset: Option<usize>,
    /// Entries per page (default 64, 1..64); the encoded byte budget can shorten a page.
    #[schemars(range(min = 1, max = 64))]
    limit: Option<usize>,
}

/// Functions one decompile call takes.
const MAX_DECOMPILE_FUNCTIONS: usize = 16;
/// JSON bytes a multi-function result may take, under the tool result cap.
const DECOMPILE_LIST_BYTES: usize = MAX_RESULT_CHARS - 2_000;
/// Wall-clock time after which a multi-function call decompiles no further function, naming the rest in `next`.
const DECOMPILE_LIST_TIME: std::time::Duration = std::time::Duration::from_secs(60);

fn decompile_tool(project: &Project, args: DecompileToolArgs) -> Result<Value, ApiError> {
    match &args.at {
        DecompileAt::One(at) => decompile_one(&crate::decompile::Ready::new(project), at, &args),
        DecompileAt::Several(list) => decompile_several(project, list, &args),
    }
}

/// Several functions' code views in one result, in the order given: each as `decompile` returns it (with `at`), or
/// its error; those that do not fit the result budget are named in `remaining` for the next call. A function too long
/// to share a result is left for a call of its own, which pages its C.
fn decompile_several(project: &Project, list: &[String], args: &DecompileToolArgs) -> Result<Value, ApiError> {
    if list.is_empty() || list.len() > MAX_DECOMPILE_FUNCTIONS {
        return Err(ApiError::Invalid(format!("at takes 1..={MAX_DECOMPILE_FUNCTIONS} addresses or names")));
    }
    if args.page.is_some() {
        return Err(ApiError::Invalid("page applies to one function: pass at as a single address".into()));
    }
    let started = std::time::Instant::now();
    // Entries naming one function (a name and its address, Thumb bit or not) are decompiled once.
    let mut seen = std::collections::HashSet::new();
    let targets: Vec<(&String, Result<u64, String>)> = list
        .iter()
        .map(|at| {
            let resolved = project.resolve(at).map(|address| project.thumb_code_address(address).0);
            (at, resolved.map_err(|error| error.to_string()))
        })
        .filter(|(_, resolved)| {
            resolved.as_ref().is_err() || resolved.as_ref().is_ok_and(|address| seen.insert(*address))
        })
        .collect();
    let (rows, out_of_time) = decompile_rows(project, &targets, args, started);
    let mut functions: Vec<Value> = Vec::new();
    let mut remaining: Vec<String> = Vec::new();
    let mut alone = Vec::new();
    let mut timed_out = false;
    let mut decompiled = std::collections::HashSet::new();
    for ((at, _), row) in targets.iter().zip(rows) {
        if !remaining.is_empty() {
            remaining.push((*at).clone());
            continue;
        }
        let Some(mut row) = row else {
            // Not started: past the time budget, or once the rows before it filled a result.
            timed_out = out_of_time;
            remaining.push((*at).clone());
            continue;
        };
        // An address inside a function (or with a stray Thumb bit) decompiles the function another entry named.
        if let Some(entry) = row.get("address").and_then(Value::as_str)
            && !decompiled.insert(entry.to_owned())
        {
            continue;
        }
        let paged = row.get("code_page").is_some_and(|page| page["pages"] != 1);
        if let Some(object) = row.as_object_mut() {
            object.insert("at".to_owned(), Value::from(at.as_str()));
        }
        if paged || row.to_string().len() > DECOMPILE_LIST_BYTES {
            alone.push((*at).clone());
            continue;
        }
        functions.push(row);
        // The result as built, measured: past the budget, the last function waits for the next call.
        if decompile_list_result(&functions, &remaining, &alone, args, timed_out).to_string().len()
            > DECOMPILE_LIST_BYTES
        {
            functions.pop();
            remaining.push((*at).clone());
        }
    }
    // Names in `remaining` and `decompile_alone` can be long: drop functions until the whole result fits.
    let mut result = decompile_list_result(&functions, &remaining, &alone, args, timed_out);
    while result.to_string().len() > DECOMPILE_LIST_BYTES
        && let Some(last) = functions.pop()
    {
        if let Some(at) = last.get("at").and_then(Value::as_str) {
            remaining.insert(0, at.to_owned());
        }
        result = decompile_list_result(&functions, &remaining, &alone, args, timed_out);
    }
    Ok(result)
}

/// Supervised worker processes a decompile list decompiles in at once, and functions each does. In-process
/// decompilation shares one engine (behind the project's decompiler lock), so it runs one at a time.
const DECOMPILE_LIST_THREADS: usize = 4;
const DECOMPILE_LIST_BATCH: usize = 4;

/// Each target's list row (its code view without variables and structure rows, or its error), in order; `None` for
/// one not started: past the time budget, or once the rows done already fill a result. True when the time budget
/// is what stopped them.
fn decompile_rows(
    project: &Project,
    targets: &[(&String, Result<u64, String>)],
    args: &DecompileToolArgs,
    started: std::time::Instant,
) -> (Vec<Option<Value>>, bool) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let ready = crate::decompile::Ready::new(project);
    let row = |at: &str, resolved: &Result<u64, String>| {
        let mut row = match resolved {
            Ok(_) => decompile_one(&ready, at, args)
                .unwrap_or_else(|error| serde_json::json!({ "error": error.to_string() })),
            Err(error) => serde_json::json!({ "error": error }),
        };
        if let Some(object) = row.as_object_mut() {
            // The variables and structure rows take twice the C's bytes; a list is read for its C, so they are
            // counted here and given by a call for the one function.
            if let Some(Value::Array(variables)) = object.remove("variables") {
                object.insert("variables_count".to_owned(), Value::from(variables.len()));
            }
            object.remove("structure_metadata");
        }
        row
    };
    let threads = if project.decompiles_in_worker() {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        DECOMPILE_LIST_THREADS.min(cores).min(targets.len()).max(1)
    } else {
        1
    };
    // One batch a thread where the list is short.
    let batch = targets.len().div_ceil(threads).clamp(1, DECOMPILE_LIST_BATCH);
    let batches: Vec<_> = targets.chunks(batch).collect();
    // A batch's functions, then what their C shows the constant arguments of, each in one worker.
    let prepare = |batch: &[(&String, Result<u64, String>)]| {
        if threads == 1 || args.exact_entry || args.explore_encrypted {
            return;
        }
        let addresses: Vec<u64> = batch.iter().filter_map(|(_, resolved)| resolved.clone().ok()).collect();
        ready.prepare(addresses.iter().copied());
        let made = addresses.iter().filter_map(|&address| ready.made(address));
        ready
            .prepare(made.flat_map(|made| crate::constant_data::callees(project, &made.structure)).collect::<Vec<_>>());
    };
    let next = AtomicUsize::new(0);
    let bytes = AtomicUsize::new(0);
    let out_of_time = AtomicBool::new(false);
    // Entries inside one function give one row in the result: its bytes count once.
    let counted = std::sync::Mutex::new(std::collections::HashSet::new());
    let rows: Vec<std::sync::Mutex<Option<Value>>> = targets.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let work = || {
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(targets) = batches.get(index) else { break };
            if bytes.load(Ordering::Relaxed) > DECOMPILE_LIST_BYTES {
                break;
            }
            if started.elapsed() >= DECOMPILE_LIST_TIME {
                out_of_time.store(true, Ordering::Relaxed);
                break;
            }
            prepare(targets);
            for (index, (at, resolved)) in
                targets.iter().enumerate().map(|(place, target)| (index * batch + place, target))
            {
                // One the batch left out is decompiled alone now, unless time ran out meanwhile.
                let left_out = resolved.as_ref().is_ok_and(|&address| ready.made(address).is_none());
                if left_out && started.elapsed() >= DECOMPILE_LIST_TIME {
                    out_of_time.store(true, Ordering::Relaxed);
                    continue;
                }
                let value = row(at, resolved);
                // A function left for a call of its own takes no room in this result.
                let size = value.to_string().len();
                let paged = value.get("code_page").is_some_and(|page| page["pages"] != 1);
                let entry =
                    value.get("address").and_then(Value::as_str).map_or_else(|| format!("#{index}"), str::to_owned);
                let first = counted.lock().unwrap_or_else(|poison| poison.into_inner()).insert(entry);
                if first && !paged && size <= DECOMPILE_LIST_BYTES {
                    bytes.fetch_add(size, Ordering::Relaxed);
                }
                *rows[index].lock().unwrap_or_else(|poison| poison.into_inner()) = Some(value);
            }
        }
    };
    if threads == 1 {
        work();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(work);
            }
        });
    }
    let rows = rows.into_iter().map(|row| row.into_inner().unwrap_or_else(|poison| poison.into_inner())).collect();
    (rows, out_of_time.into_inner())
}

/// Removes the local variable declarations Ghidra prints at the top of a function body (the lines after `{` up to
/// the first blank line, each a declaration) from a decompilation's `code`, counted in `declarations_omitted`. The
/// tokens of the removed lines go, and the spans of those after them move with the text.
fn drop_declarations(value: &mut Value) {
    let Some(code) = value.get("code").and_then(Value::as_str) else { return };
    let Some((code, dropped, removed)) = without_declarations(code) else { return };
    value["code"] = Value::from(code);
    value["declarations_omitted"] = Value::from(dropped);
    if let Some(tokens) = value.get_mut("tokens").and_then(Value::as_array_mut) {
        let span = |token: &Value| {
            let span = token.get("span")?.as_array()?;
            Some((usize::try_from(span.first()?.as_u64()?).ok()?, usize::try_from(span.get(1)?.as_u64()?).ok()?))
        };
        tokens.retain(|token| span(token).is_none_or(|(start, end)| end <= removed.start || removed.end <= start));
        for token in tokens.iter_mut() {
            if let Some((start, end)) = span(token).filter(|&(start, _)| start >= removed.end) {
                token["span"] = serde_json::json!([start - removed.len(), end - removed.len()]);
            }
        }
    }
}

/// `code` without the declaration block of its body, how many lines that dropped, and the byte range it removed;
/// `None` when it has none.
pub(crate) fn without_declarations(code: &str) -> Option<(String, usize, std::ops::Range<usize>)> {
    let lines: Vec<&str> = code.split_inclusive('\n').collect();
    let open = lines.iter().position(|line| line.trim_end() == "{")?;
    let first = open + 1;
    let blank = first + lines[first..].iter().position(|line| line.trim().is_empty())?;
    let declaration = |line: &&str| {
        let text = line.trim_end();
        let body = text.strip_prefix("  ").unwrap_or("");
        !body.is_empty()
            && !body.starts_with(' ')
            && body.ends_with(';')
            && body.split_whitespace().count() >= 2
            && !body.contains(['=', '"', '\''])
            && !body.starts_with("return")
            && !body.starts_with("goto ")
            && !body.starts_with("/*")
            && (!body.contains('(') || body.contains("(*"))
    };
    if blank == first || !lines[first..blank].iter().all(declaration) {
        return None;
    }
    let start: usize = lines[..first].iter().map(|line| line.len()).sum();
    let end = start + lines[first..=blank].iter().map(|line| line.len()).sum::<usize>();
    Some((format!("{}{}", &code[..start], &code[end..]), blank - first, start..end))
}

/// A multi-function decompile result: the functions, and (when some are left) a `next` call that continues with the
/// same view and options.
fn decompile_list_result(
    functions: &[Value],
    remaining: &[String],
    alone: &[String],
    args: &DecompileToolArgs,
    timed_out: bool,
) -> Value {
    let mut result = serde_json::json!({ "functions": functions, "returned": functions.len() });
    if functions.iter().any(|row| row.get("variables_count").is_some()) {
        result["omitted"] =
            Value::from("variables and structure_metadata of each function: decompile it alone for them");
    }
    if !remaining.is_empty() {
        let mut next = serde_json::json!({ "at": remaining });
        if let Some(view) = args.view {
            next["view"] = serde_json::to_value(view).unwrap_or(Value::Null);
        }
        if args.exact_entry {
            next["exact_entry"] = Value::Bool(true);
        }
        if args.explore_encrypted {
            next["explore_encrypted"] = Value::Bool(true);
        }
        if args.declarations == Some(false) {
            next["declarations"] = Value::Bool(false);
        }
        result["next"] = next;
        result["next_note"] = Value::from(if timed_out {
            "the call's time budget is spent: decompile with these arguments continues"
        } else {
            "the result budget is full: decompile with these arguments continues"
        });
    }
    if !alone.is_empty() {
        result["decompile_alone"] = serde_json::json!(alone);
        result["decompile_alone_note"] =
            Value::from("these functions' C is too long to share a result: decompile each alone, which pages it");
    }
    result
}

fn decompile_one(ready: &crate::decompile::Ready, at: &str, args: &DecompileToolArgs) -> Result<Value, ApiError> {
    let project = ready.project();
    let (address, thumb_note) = project.thumb_code_address(project.resolve(at)?);
    let mut made = None;
    let value = if args.exact_entry {
        serde_json::to_value(project.decompile_entry(&crate::DecompileEntryRequest {
            address,
            validation: crate::EntryValidation::AnalystAsserted,
        })?)
    } else if args.explore_encrypted {
        serde_json::to_value(project.decompile_encrypted(address)?)
    } else {
        let result = ready.decompile(address)?;
        let value = serde_json::to_value(&*result);
        made = Some(result);
        value
    };
    let mut value = value.map_err(|error| ApiError::Invalid(format!("decompilation serialization: {error}")))?;
    // In the tool's view only: the cached decompilation keeps Ghidra's C as it came.
    crate::unreachable_blocks::collapse(&mut value);
    crate::inline_strings::annotate(&mut value, project.binary.target().data_big_endian);
    // An exact entry's C stays within its bounded context, which other functions are outside of.
    if let Some(made) = &made {
        crate::constant_data::annotate(ready, &made.structure, &mut value)?;
    }
    if args.declarations == Some(false) {
        drop_declarations(&mut value);
    }
    value["decompiler"] = Value::from(decompiler_mode(project));
    if let Some(region) = project.encrypted_region_at(address).filter(|_| args.explore_encrypted) {
        value["warning"] = Value::from(format!(
            "decompiled inside code judged encrypted or packed; the C is likely noise: {}",
            region.explain()
        ));
    }
    let mut value = match args.view {
        Some(view) => crate::tool_views::project_decompilation(value, view, args.page)?,
        None => crate::tool_views::default_decompilation_view(value, args.page)?,
    };
    // Pages split the C without its declarations: the next page needs the same option.
    if args.declarations == Some(false)
        && let Some(page) = value.get_mut("code_page")
    {
        page["declarations"] = Value::Bool(false);
    }
    if let Some(next) = decompilation_hint(&value, address) {
        value["next"] = Value::String(next);
    }
    Ok(with_note(value, thumb_note))
}

/// The evaluate_function hint for a decompile view: from its C, unless that is one page of a longer function.
pub(crate) fn decompilation_hint(view: &Value, address: u64) -> Option<String> {
    let whole = view.get("code_page").is_none_or(|page| page["pages"] == 1);
    view.get("code").and_then(Value::as_str).filter(|_| whole).and_then(|code| evaluate_hint(code, address))
}

/// Characters of decompiled C up to which a function counts as small enough to point at evaluate_function.
const EVALUATE_HINT_CHARS: usize = 4000;

/// For a small function that takes arguments and returns a value, a pointer to evaluate_function: agents asked what
/// such a function returns tend to trace its loops and bit operations by hand, and get them wrong.
pub(crate) fn evaluate_hint(code: &str, address: u64) -> Option<String> {
    if code.len() > EVALUATE_HINT_CHARS {
        return None;
    }
    // The signature is the first line outside comments (a `/* WARNING: ... (ram,0x1010) */` header comes first).
    let mut in_comment = false;
    let header = code.lines().find(|line| {
        let line = line.trim_start();
        if in_comment {
            in_comment = !line.contains("*/");
            return false;
        }
        if line.starts_with("/*") {
            in_comment = !line.contains("*/");
            return false;
        }
        !line.starts_with("//") && line.contains('(')
    })?;
    let (signature, parameters) = header.split_once('(')?;
    let parameters = parameters.trim_end().trim_end_matches(')').trim();
    let returns_value = !signature.trim_start().starts_with("void ") && !signature.contains("noreturn");
    (returns_value && !parameters.is_empty() && parameters != "void").then(|| {
        format!(
            "what it returns for given arguments: evaluate_function {{\"at\": \"{address:#x}\", \"args\": [...]}} \
             runs it (return_bits/return_float for the width); do not trace it by hand"
        )
    })
}

/// `value` with `note` (what was done to the address the caller passed) added: on an object as `note`, on a list
/// on its first row.
fn with_note(mut value: Value, note: Option<String>) -> Value {
    let Some(note) = note else { return value };
    let target = match &mut value {
        Value::Array(rows) => rows.first_mut(),
        other => Some(other),
    };
    if let Some(Value::Object(fields)) = target {
        fields.insert("note".to_owned(), Value::from(note));
    }
    value
}

/// Where `project` runs native decompilation: `supervised` in the worker process, or `in-process` beside the
/// server's own parsing when no worker was found.
fn decompiler_mode(project: &Project) -> &'static str {
    if project.decompiles_in_worker() { "supervised" } else { "in-process" }
}

fn decompilation_view(value: Value, view: DecompileView) -> Result<Value, ApiError> {
    project_tool_view(value, ToolViewKind::Decompile, view)
}

fn entry_diagnostics_page(
    report: rampage_analysis::entry_audit::EntryAudit,
    offset: usize,
    limit: usize,
) -> Result<Value, ApiError> {
    if !(1..=64).contains(&limit) {
        return Err(ApiError::Invalid("entry diagnostic limit must be 1..64".to_owned()));
    }
    let mut value = serde_json::to_value(report)
        .map_err(|error| ApiError::Invalid(format!("entry diagnostic serialization: {error}")))?;
    let mut rows = value["entries"]
        .take()
        .as_array()
        .cloned()
        .ok_or_else(|| ApiError::Invalid("entry diagnostic rows unavailable".to_owned()))?;
    let offset = offset.min(rows.len());
    value["entries"] = serde_json::json!([]);
    value["entries_total"] = serde_json::json!(rows.len());
    value["offset"] = serde_json::json!(offset);
    value["limit"] = serde_json::json!(limit);
    value["more"] = Value::Bool(false);
    value["next_offset"] = Value::Null;
    value["byte_capped"] = Value::Bool(false);
    value["transport"] = serde_json::json!({
        "json_byte_budget": MAX_RESULT_CHARS,
        "names_omitted_total": 0,
        "note": "Paging and omitted display aliases do not change code samples or declaration counts."
    });
    let envelope = value.to_string().len() + 256;
    if envelope >= MAX_RESULT_CHARS {
        return Err(ApiError::Invalid("entry diagnostic envelope exceeds the JSON byte budget".to_owned()));
    }
    let mut names_omitted = 0usize;
    for row in &mut rows {
        if row.to_string().len() + 1 + envelope <= MAX_RESULT_CHARS {
            continue;
        }
        let mut omitted = 0usize;
        if let Some(origins) = row["origins"].as_array_mut() {
            for origin in origins {
                if origin["name"].is_string() {
                    origin["name"] = Value::Null;
                    origin["name_omitted"] = Value::Bool(true);
                    omitted += 1;
                }
            }
        }
        row["transport_names_omitted"] = serde_json::json!(omitted);
        names_omitted += omitted;
        if row.to_string().len() + 1 + envelope > MAX_RESULT_CHARS {
            return Err(ApiError::Invalid("entry diagnostic row exceeds the JSON byte budget".to_owned()));
        }
    }
    value["transport"]["names_omitted_total"] = serde_json::json!(names_omitted);
    let mut entries = Vec::new();
    let mut bytes = envelope;
    for row in rows.iter().skip(offset).take(limit) {
        let row_bytes = row.to_string().len() + 1;
        if bytes + row_bytes > MAX_RESULT_CHARS {
            value["byte_capped"] = Value::Bool(true);
            break;
        }
        bytes += row_bytes;
        entries.push(row.clone());
    }
    let next = offset + entries.len();
    value["more"] = Value::Bool(next < rows.len());
    if next < rows.len() {
        value["next_offset"] = serde_json::json!(next);
    }
    value["entries"] = Value::Array(entries);
    if value.to_string().len() > MAX_RESULT_CHARS {
        return Err(ApiError::Invalid("entry diagnostic result exceeds the JSON byte budget".to_owned()));
    }
    Ok(value)
}

#[cfg(test)]
#[path = "tools/entry_diagnostics_tests.rs"]
mod entry_diagnostics_tests;

#[derive(serde::Deserialize, JsonSchema)]
struct DebugImportArgs {
    #[serde(default)]
    apply: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DebugLayoutImportArgs {
    /// Apply the complete reviewed import atomically; omitted or false is a read-only fresh preview.
    #[serde(default)]
    apply: bool,
    /// Exact lowercase SHA-256 from a fresh preview. Required with apply=true, otherwise omitted.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    review_sha256: Option<String>,
    /// Evidence rows to skip, including read-only projection and virtual evidence; never a write subset.
    offset: Option<usize>,
    /// Evidence rows per page (default 100, 1..=1000), also limited to 60000 JSON bytes.
    #[schemars(range(min = 1, max = 1000))]
    limit: Option<usize>,
}

impl DebugLayoutImportArgs {
    fn validate(&self) -> Result<(), String> {
        if self.apply != self.review_sha256.is_some() {
            return Err("apply=true and review_sha256 must be supplied together; nothing imported".to_owned());
        }
        if let Some(digest) = &self.review_sha256 {
            parse_debug_layout_review_sha256(digest)?;
        }
        if !(1..=1000).contains(&self.limit.unwrap_or(DEFAULT_PAGE)) {
            return Err("limit must be in 1..=1000; nothing imported".to_owned());
        }
        Ok(())
    }
}

/// Validates a reviewed layout digest before a CLI or MCP client opens an image or its annotation sidecar.
pub fn parse_debug_layout_review_sha256(text: &str) -> Result<String, String> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
        return Err("review_sha256 must be exactly 64 lowercase hexadecimal characters; nothing imported".to_owned());
    }
    Ok(text.to_owned())
}

/// Preflights shared-tool arguments before opening source images or annotation sidecars.
pub fn validate_debug_layout_arguments(input: &Value) -> Result<(), String> {
    if input.to_string().len() > 48_000 {
        return Err("debug layout arguments exceed the input byte budget; nothing imported".to_owned());
    }
    let args: DebugLayoutImportArgs = arguments(input.clone())?;
    args.validate()
}

fn debug_layout_receipt(apply_requested: Option<bool>) -> Value {
    serde_json::json!({
        "ok": false, "status": "rejected", "apply_requested": apply_requested,
        "whole_apply_succeeded": false, "review_sha256": null, "image_sha256": null,
        "compiler_spec_sha256": null, "types_total": null, "fields_total": null,
        "functions_total": null, "approved_total": null, "preserved_total": null,
        "applied_total": 0, "imported_types_total": 0, "warnings_total": null,
        "producer_types_total": null, "producer_fields_total": null, "producer_functions_total": null,
        "producer_parameters_total": null, "producer_warnings_total": null,
        "projections_total": null, "vtables_total": null, "vtable_slots_total": null,
        "virtual_methods_total": null, "virtual_warnings_total": null, "virtual_limitations_total": null,
        "details_total": null, "offset": 0, "limit": 0, "details": [],
        "more": false, "next_offset": null, "byte_capped": false,
        "error": null, "error_truncated": false,
    })
}

/// A bounded, unambiguous failure receipt, including failures before the shared layout tool can run.
pub fn debug_layout_import_error(message: &str, apply_requested: Option<bool>) -> String {
    let mut receipt = debug_layout_receipt(apply_requested);
    let bounded = pdb_bounded_text(message, MAX_PDB_ERROR_BYTES);
    receipt["error"] = Value::String(bounded.to_owned());
    receipt["error_truncated"] = Value::Bool(bounded.len() != message.len());
    receipt.to_string()
}

fn debug_layout_detail_capacity() -> Result<usize, ApiError> {
    let mut envelope = debug_layout_receipt(Some(false));
    for (key, value) in envelope.as_object_mut().unwrap() {
        if key.ends_with("_total") || matches!(key.as_str(), "offset" | "limit" | "next_offset") {
            *value = serde_json::json!(usize::MAX);
        } else if key.ends_with("_sha256") {
            *value = Value::String("f".repeat(64));
        }
    }
    envelope["error"] = Value::String("\0".repeat(MAX_PDB_ERROR_BYTES));
    MAX_RESULT_CHARS
        .checked_sub(envelope.to_string().len() + 512)
        .filter(|capacity| *capacity >= 32_000)
        .ok_or_else(|| ApiError::Invalid("debug layout receipt exceeds output capacity; nothing imported".to_owned()))
}

fn debug_layout_value(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|error| ApiError::Invalid(format!("debug layout evidence: {error}")))
}

fn debug_layout_rows(review: &crate::DebugLayoutReview) -> Result<Vec<Value>, ApiError> {
    let mut rows = Vec::new();
    let necessary: std::collections::BTreeSet<_> = review
        .report
        .functions
        .iter()
        .filter(|function| review.approved.contains(&function.address))
        .flat_map(|function| function.dependencies.iter().map(String::as_str))
        .collect();
    for ty in &review.report.types {
        let status = if necessary.contains(ty.layout.name.as_str()) { "verified" } else { "unverified" };
        let mut data = debug_layout_value(ty)?;
        data["layout"].as_object_mut().unwrap().remove("fields");
        data.as_object_mut().unwrap().remove("projections");
        rows.push(serde_json::json!({ "kind": "type", "source": "checked", "status": status, "data": data }));
        for (index, field) in ty.layout.fields.iter().enumerate() {
            let mut row = serde_json::json!({
                "kind": "field", "source": "checked", "status": status,
                "type_name": ty.layout.name, "data": debug_layout_value(field)?,
            });
            if ty.projections.iter().any(|projection| match projection {
                crate::DebugLayoutProjection::OpaqueVptr { field_index, .. } => *field_index == index,
            }) {
                row["storage_role"] = serde_json::json!("opaque_projection_storage_not_exact_producer_type");
            }
            rows.push(row);
        }
    }
    for function in &review.report.functions {
        let status = if review.approved.contains(&function.address) {
            "approved"
        } else if review.preserved.contains(&function.address) {
            "preserved"
        } else {
            "not_approved"
        };
        rows.push(serde_json::json!({
            "kind": "function", "source": "checked", "status": status, "data": debug_layout_value(function)?,
        }));
    }
    for warning in &review.report.warnings {
        rows.push(serde_json::json!({ "kind": "warning", "source": "checked", "text": warning }));
    }
    if let Some(producer) = &review.producer_report {
        for ty in &producer.layouts {
            let mut data = debug_layout_value(ty)?;
            data.as_object_mut().unwrap().remove("fields");
            rows.push(serde_json::json!({
                "kind": "type", "source": "producer", "status": "preview_only", "data": data,
            }));
            for field in &ty.fields {
                rows.push(serde_json::json!({
                    "kind": "field", "source": "producer", "status": "preview_only",
                    "type_id": debug_layout_value(ty.id)?, "type_name": ty.emitted_name,
                    "data": debug_layout_value(field)?,
                }));
            }
        }
        for function in &producer.signatures {
            let mut data = debug_layout_value(function)?;
            data.as_object_mut().unwrap().remove("parameters");
            rows.push(serde_json::json!({
                "kind": "function", "source": "producer", "status": "preview_only", "data": data,
            }));
            for parameter in &function.parameters {
                rows.push(serde_json::json!({
                    "kind": "parameter", "source": "producer", "status": "preview_only",
                    "function_id": debug_layout_value(function.id)?, "data": debug_layout_value(parameter)?,
                }));
            }
        }
        for warning in &producer.warnings {
            rows.push(serde_json::json!({ "kind": "warning", "source": "producer", "text": warning }));
        }
    }
    for ty in &review.report.types {
        for projection in &ty.projections {
            rows.push(serde_json::json!({
                "kind": "projection", "source": "virtual_evidence", "status": "read_only",
                "type_name": ty.layout.name, "data": debug_layout_value(projection)?,
                "storage_role": "opaque_projection_storage_not_exact_producer_type",
            }));
        }
    }
    for table in &review.virtual_evidence.tables {
        let table_address = format!("{:#x}", table.raw.address);
        let mut data = debug_layout_value(&table.raw)?;
        data.as_object_mut().unwrap().remove("slots");
        rows.push(serde_json::json!({
            "kind": "vtable", "source": "virtual_evidence", "status": "read_only",
            "table_address": table_address, "data": data,
        }));
        for slot in &table.raw.slots {
            rows.push(serde_json::json!({
                "kind": "vtable_slot", "source": "virtual_evidence", "status": "read_only",
                "table_address": table_address, "data": debug_layout_value(slot)?,
            }));
        }
        for method in &table.methods {
            rows.push(serde_json::json!({
                "kind": "virtual_method", "source": "virtual_evidence", "status": "read_only",
                "table_address": table_address, "slot_index": method.slot_index,
                "data": debug_layout_value(method)?,
            }));
        }
    }
    for (kind, messages) in
        [("warning", &review.virtual_evidence.warnings), ("limitation", &review.virtual_evidence.limitations)]
    {
        for text in messages {
            rows.push(serde_json::json!({
                "kind": kind, "source": "virtual_evidence", "status": "read_only", "text": text,
            }));
        }
    }
    Ok(rows)
}

fn debug_layout_page(review: &crate::DebugLayoutReview, offset: usize, limit: usize) -> Result<Value, ApiError> {
    let capacity = debug_layout_detail_capacity()?;
    let rows = debug_layout_rows(review)?;
    let sizes: Vec<_> = rows.iter().map(|row| row.to_string().len() + 1).collect();
    if sizes.iter().any(|size| *size > capacity) {
        return Err(ApiError::Invalid(
            "debug layout evidence row exceeds output capacity; nothing imported".to_owned(),
        ));
    }
    let mut receipt = debug_layout_receipt(Some(false));
    receipt["ok"] = Value::Bool(true);
    receipt["status"] = serde_json::json!("preview");
    receipt["review_sha256"] = serde_json::json!(review.review_sha256);
    receipt["image_sha256"] = serde_json::json!(review.image_sha256);
    receipt["compiler_spec_sha256"] = serde_json::json!(review.compiler_spec_sha256);
    receipt["types_total"] = serde_json::json!(review.report.types.len());
    let fields_total = review.report.types.iter().map(|ty| ty.layout.fields.len()).sum::<usize>();
    receipt["fields_total"] = serde_json::json!(fields_total);
    receipt["functions_total"] = serde_json::json!(review.report.functions.len());
    receipt["approved_total"] = serde_json::json!(review.approved.len());
    receipt["preserved_total"] = serde_json::json!(review.preserved.len());
    receipt["warnings_total"] = serde_json::json!(review.report.warnings.len());
    let producer = review.producer_report.as_ref();
    receipt["producer_types_total"] = serde_json::json!(producer.map_or(0, |report| report.layouts.len()));
    receipt["producer_fields_total"] = serde_json::json!(
        producer.map_or(0, |report| { report.layouts.iter().map(|ty| ty.fields.len()).sum::<usize>() })
    );
    receipt["producer_functions_total"] = serde_json::json!(producer.map_or(0, |report| report.signatures.len()));
    receipt["producer_parameters_total"] = serde_json::json!(
        producer
            .map_or(0, |report| { report.signatures.iter().map(|function| function.parameters.len()).sum::<usize>() })
    );
    receipt["producer_warnings_total"] = serde_json::json!(producer.map_or(0, |report| report.warnings.len()));
    receipt["projections_total"] =
        serde_json::json!(review.report.types.iter().map(|ty| ty.projections.len()).sum::<usize>());
    let virtual_evidence = &review.virtual_evidence;
    receipt["vtables_total"] = serde_json::json!(virtual_evidence.tables.len());
    receipt["vtable_slots_total"] =
        serde_json::json!(virtual_evidence.tables.iter().map(|table| table.raw.slots.len()).sum::<usize>());
    receipt["virtual_methods_total"] =
        serde_json::json!(virtual_evidence.tables.iter().map(|table| table.methods.len()).sum::<usize>());
    receipt["virtual_warnings_total"] = serde_json::json!(virtual_evidence.warnings.len());
    receipt["virtual_limitations_total"] = serde_json::json!(virtual_evidence.limitations.len());
    let total = rows.len();
    let offset = offset.min(total);
    receipt["details_total"] = serde_json::json!(total);
    receipt["offset"] = serde_json::json!(offset);
    receipt["limit"] = serde_json::json!(limit);
    let mut bytes = 0;
    let count = sizes
        .iter()
        .skip(offset)
        .take(limit)
        .take_while(|size| {
            bytes += **size;
            bytes <= capacity
        })
        .count();
    let next = offset + count;
    receipt["byte_capped"] = Value::Bool(count < limit.min(total - offset));
    receipt["details"] = Value::Array(rows.into_iter().skip(offset).take(count).collect());
    receipt["more"] = Value::Bool(next < total);
    receipt["next_offset"] = if next < total { serde_json::json!(next) } else { Value::Null };
    Ok(receipt)
}

fn import_debug_layout_page(project: &Project, args: DebugLayoutImportArgs) -> Result<Value, ApiError> {
    args.validate().map_err(ApiError::Invalid)?;
    let review = project.review_debug_layouts()?;
    debug_layout_page_before_apply(&review, &args, |digest| project.apply_reviewed_debug_layouts(digest))
}

fn debug_layout_page_before_apply(
    review: &crate::DebugLayoutReview,
    args: &DebugLayoutImportArgs,
    apply: impl FnOnce(&str) -> Result<crate::DebugLayoutReview, ApiError>,
) -> Result<Value, ApiError> {
    // Serialize every evidence row and reserve the whole receipt before any annotation action.
    let mut receipt = debug_layout_page(review, args.offset.unwrap_or(0), args.limit.unwrap_or(DEFAULT_PAGE))?;
    if let Some(digest) = &args.review_sha256 {
        if review.review_sha256 != *digest {
            return Err(ApiError::Invalid(
                "debug layout review changed; preview and review again; nothing imported".to_owned(),
            ));
        }
        let applied = apply(digest)?;
        debug_layout_applied_receipt(&mut receipt, &applied);
    }
    Ok(receipt)
}

fn debug_layout_applied_receipt(receipt: &mut Value, applied: &crate::DebugLayoutReview) {
    receipt["apply_requested"] = Value::Bool(true);
    receipt["whole_apply_succeeded"] = Value::Bool(true);
    receipt["status"] = serde_json::json!("applied");
    if let Some(imported) = &applied.imported {
        receipt["applied_total"] = serde_json::json!(imported.applied.len());
        receipt["preserved_total"] = serde_json::json!(imported.preserved.len());
        receipt["imported_types_total"] = serde_json::json!(imported.imported_types.len());
        for row in receipt["details"].as_array_mut().unwrap() {
            if row["source"] != "checked" {
                continue;
            }
            let is_applied = match row["kind"].as_str() {
                Some("function") => imported
                    .applied
                    .iter()
                    .any(|address| row["data"]["address"].as_str() == Some(format!("{address:#x}").as_str())),
                Some("type") => imported.imported_types.iter().any(|name| row["data"]["layout"]["name"] == *name),
                Some("field") => imported.imported_types.iter().any(|name| row["type_name"] == *name),
                _ => false,
            };
            if is_applied {
                row["status"] = serde_json::json!("applied");
            } else if row["kind"] == "function"
                && imported
                    .preserved
                    .iter()
                    .any(|address| row["data"]["address"].as_str() == Some(format!("{address:#x}").as_str()))
            {
                row["status"] = serde_json::json!("preserved");
            }
        }
    }
}

#[cfg(test)]
#[path = "tools/debug_layout_tests.rs"]
mod debug_layout_tests;

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbImportArgs {
    /// Explicit PDB file path. No automatic sidecar, recorded path, symbol server or download is used.
    pdb: std::path::PathBuf,
    /// Persist eligible names as one undoable batch; omitted or false only previews.
    #[serde(default)]
    apply: bool,
    /// Details to skip: function rows first, then warnings. Does not select which names are applied.
    offset: Option<usize>,
    /// Details per page (default 100, 1..=1000); the byte budget can shorten the page further.
    #[schemars(range(min = 1, max = 1000))]
    limit: Option<usize>,
}

fn pdb_receipt(apply_requested: Option<bool>) -> Value {
    serde_json::json!({
        "ok": false,
        "status": "rejected",
        "apply_requested": apply_requested,
        "whole_apply_succeeded": false,
        "identity": null,
        "preview_total": null,
        "applied_total": 0,
        "preserved_total": null,
        "warnings_total": null,
        "details_total": null,
        "offset": 0,
        "limit": 0,
        "details": [],
        "more": false,
        "next_offset": null,
        "byte_capped": false,
        "error": null,
        "error_truncated": false,
    })
}

fn pdb_detail_capacity() -> Result<usize, ApiError> {
    // Reserve the largest receipt, including an escaped error, before any annotation action.
    let mut envelope = pdb_receipt(Some(false));
    envelope["identity"] = serde_json::json!({ "guid": "f".repeat(32), "age": u32::MAX });
    for field in [
        "preview_total",
        "applied_total",
        "preserved_total",
        "warnings_total",
        "details_total",
        "offset",
        "limit",
        "next_offset",
    ] {
        envelope[field] = serde_json::json!(usize::MAX);
    }
    envelope["error"] = Value::String("\0".repeat(MAX_PDB_ERROR_BYTES));
    MAX_RESULT_CHARS
        .checked_sub(envelope.to_string().len())
        .filter(|capacity| *capacity >= 6 * MAX_PDB_DETAIL_BYTES + 512)
        .ok_or_else(|| ApiError::Invalid("PDB receipt cannot fit the tool output budget; nothing imported".to_owned()))
}

fn pdb_bounded_text(text: &str, budget: usize) -> &str {
    let mut end = text.len().min(budget);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A bounded JSON failure receipt, also used for MCP failures before the shared PDB tool can run.
pub fn pdb_import_error(message: &str, apply_requested: Option<bool>) -> String {
    let mut receipt = pdb_receipt(apply_requested);
    let bounded = pdb_bounded_text(message, MAX_PDB_ERROR_BYTES);
    receipt["error"] = Value::String(bounded.to_owned());
    receipt["error_truncated"] = Value::Bool(bounded.len() != message.len());
    receipt.to_string()
}

fn import_pdb_page(project: &Project, args: PdbImportArgs) -> Result<Value, ApiError> {
    let limit = args.limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::Invalid("limit must be in 1..=1000; nothing imported".to_owned()));
    }
    let capacity = pdb_detail_capacity()?;
    let imported = project.import_pdb_names(&args.pdb, args.apply)?;
    Ok(pdb_import_page(imported, args.apply, args.offset.unwrap_or(0), limit, capacity))
}

fn pdb_import_page(imported: crate::PdbImport, apply: bool, offset: usize, limit: usize, capacity: usize) -> Value {
    let mut receipt = pdb_receipt(Some(apply));
    receipt["ok"] = Value::Bool(true);
    receipt["status"] = Value::String(if apply { "applied" } else { "preview" }.to_owned());
    receipt["whole_apply_succeeded"] = Value::Bool(apply);
    receipt["identity"] = imported.preview.identity.as_ref().map_or(
        Value::Null,
        |identity| serde_json::json!({ "guid": rampage_arch::hex::bytes(&identity.guid), "age": identity.age }),
    );
    let preview_total = imported.preview.functions.len();
    let warnings_total = imported.preview.warnings.len();
    let details_total = preview_total + warnings_total;
    let offset = offset.min(details_total);
    receipt["preview_total"] = serde_json::json!(preview_total);
    receipt["applied_total"] = serde_json::json!(imported.applied.len());
    receipt["preserved_total"] = serde_json::json!(imported.preserved.len());
    receipt["warnings_total"] = serde_json::json!(warnings_total);
    receipt["details_total"] = serde_json::json!(details_total);
    receipt["offset"] = serde_json::json!(offset);
    receipt["limit"] = serde_json::json!(limit);
    let applied: std::collections::BTreeSet<_> = imported.applied.into_iter().collect();
    let preserved: std::collections::BTreeSet<_> = imported.preserved.into_iter().collect();
    let mut details = Vec::new();
    let mut bytes = 0;
    for index in offset..details_total.min(offset.saturating_add(limit)) {
        let detail = if let Some(function) = imported.preview.functions.get(index) {
            let status = if applied.contains(&function.address) {
                "applied"
            } else if preserved.contains(&function.address) {
                "preserved"
            } else {
                "eligible"
            };
            let name = pdb_bounded_text(&function.name, MAX_PDB_DETAIL_BYTES);
            serde_json::json!({
                "kind": "function", "address": format!("{:#x}", function.address), "name": name,
                "name_bytes": function.name.len(), "name_truncated": name.len() != function.name.len(),
                "status": status,
            })
        } else {
            let warning = &imported.preview.warnings[index - preview_total];
            let text = pdb_bounded_text(warning, MAX_PDB_DETAIL_BYTES);
            serde_json::json!({
                "kind": "warning", "text": text, "text_bytes": warning.len(),
                "text_truncated": text.len() != warning.len(),
            })
        };
        let size = detail.to_string().len() + usize::from(!details.is_empty());
        if size > capacity - bytes {
            receipt["byte_capped"] = Value::Bool(true);
            break;
        }
        bytes += size;
        details.push(detail);
    }
    let next = offset + details.len();
    let more = next < details_total;
    receipt["details"] = Value::Array(details);
    receipt["more"] = Value::Bool(more);
    receipt["next_offset"] = if more { serde_json::json!(next) } else { Value::Null };
    receipt
}

#[derive(serde::Deserialize, JsonSchema)]
struct SignatureBuildArgs {
    /// File path to write the signature database (JSON). Required: the database is too large to return inline.
    output: String,
    /// Optional bounded JSON FuzzyBuildRequest path: explicit owned_names and source provenance.
    /// Writes a separate fuzzy database, never an exact database or project annotations.
    #[serde(default)]
    fuzzy_request: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct RecoverClassesArgs {
    /// Write the classes found as one undoable batch, replacing any earlier ones (default: report only).
    #[serde(default)]
    apply: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
struct IdentifyArgs {
    /// Optional native JSON/gzip or user-supplied PAT database, consulted before packs and builtins.
    /// FID namespaces require the separate explicitly configured trusted-host API.
    #[serde(default)]
    database: Option<String>,
    /// Separate bounded fuzzy JSON database, never an exact match or an applied name.
    /// Requires fuzzy_request; currently cannot combine with no_bundled.
    #[serde(default)]
    fuzzy_database: Option<String>,
    /// Bounded JSON FuzzySuggestRequest path: distinct cohort, 1..64 numeric entry addresses,
    /// and candidates_per_function (1..16). Required with fuzzy_database.
    #[serde(default)]
    fuzzy_request: Option<String>,
    /// Leave out the bundled databases, matching against `database` and the data packs' databases only
    /// (needs at least one of them).
    #[serde(default)]
    no_bundled: bool,
    /// Persist matched names for still-unnamed functions as user names (never overwriting existing names).
    #[serde(default)]
    apply: bool,
    /// Detail rows to skip: exact matches, pack warnings, then fuzzy suggestions. Never selects writes.
    #[serde(default)]
    offset: Option<usize>,
    /// Detail rows per page (default 100, 1..=256), also bounded to 60000 complete JSON bytes.
    #[serde(default)]
    #[schemars(range(min = 1, max = 256))]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct DotNetIlArgs {
    /// A MethodDef token (`0x0600000d`) or `Namespace.Type::Name` (nested types as `Outer/Inner`) naming one
    /// method; dotnet_metadata lists them.
    method: String,
    /// Instructions to skip, for paging: an instruction index, not an IL byte offset (use `at` for those).
    #[serde(default)]
    offset: Option<usize>,
    /// Instructions per page (default 100, at most 1000).
    #[serde(default)]
    limit: Option<usize>,
    /// Start the page at the instruction containing this IL byte offset instead of at `offset`: an `IL_0042`
    /// label, `0x42`, or decimal.
    #[serde(default)]
    at: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct BuildInfoArgs {
    /// Go dependency modules and Rust packages to skip, for paging (each list independently).
    #[serde(default)]
    offset: Option<usize>,
    /// Entries per page of each list (default 100, at most 1000).
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct DotNetArgs {
    /// The list to page: `types` (default), `pinvokes`, `attributes` or `resources`.
    #[serde(default)]
    list: crate::DotNetList,
    /// Case-insensitive filter on the selected list: types whose full name (Namespace.Name) or a method name
    /// or property/event name contains this text, P/Invoke imports by method/DLL/import, attributes by type or
    /// target, resources by name or linked File/AssemblyRef name.
    #[serde(default)]
    contains: Option<String>,
    /// With `list: attributes`, only the attributes applied to this metadata token (e.g. 0x06000001 for
    /// MethodDef row 1, 0x20000001 for the assembly).
    #[serde(default)]
    parent_token: Option<u32>,
    /// Entries of the selected list to skip, for paging.
    #[serde(default)]
    offset: Option<usize>,
    /// Entries per page (default 100, at most 1000).
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct PeResourcesArgs {
    /// Only leaves of this resource type: an RT_* name with or without the prefix (RT_VERSION, MANIFEST), a
    /// numeric type id (16), or a string type name, ignoring case.
    #[serde(default)]
    r#type: Option<String>,
    /// Matching leaves to skip, for paging.
    #[serde(default)]
    offset: Option<usize>,
    /// Leaves per page (default 100, at most 1000).
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct DetectToolsArgs {
    /// Optional file path of a user-supplied PeID `userdb.txt`, overlaid on the bundled starter database.
    #[serde(default)]
    peid: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct YaraArgs {
    /// YARA rule source text to compile and run against the binary's image bytes. Optional when a loaded data
    /// pack holds YARA rules; those always run too.
    #[serde(default)]
    rules: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct CapaArgs {
    /// Path to a directory of Mandiant capa rule YAML files (only the file-scope feature subset is evaluated).
    /// Optional when a loaded data pack holds capa rules; those are always evaluated too.
    #[serde(default)]
    rules_dir: Option<String>,
}

/// A YARA scan's matches with the data-pack problems bearing on YARA rules.
#[derive(Serialize)]
struct YaraScan {
    matches: Vec<rampage_yara::YaraMatch>,
    warnings: Vec<String>,
}

/// A capa evaluation's capabilities with the data-pack problems bearing on capa rules.
#[derive(Serialize)]
struct CapaScan {
    capabilities: Vec<rampage_capabilities::Capability>,
    warnings: Vec<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct DiscardUndoArgs {
    /// Drop the step even though undo could still revert it (no other client's edit blocks it).
    #[serde(default)]
    force: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
struct DiagnosticsArgs {
    /// Explicitly run whole-program discovery; otherwise reuse cached discovery or sample bytes only.
    #[serde(default)]
    include_discovery: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
struct RuntimeRangeArgs {
    /// Explicit runtime hexadecimal address, not a symbol or annotation alias.
    address: String,
    /// Nonzero byte count; all ranges together must fit within one MiB.
    size: u64,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RuntimeComparisonArgs {
    /// Explicit original Mach-O path; paths recorded in capture metadata are never opened.
    original: std::path::PathBuf,
    /// Original image's file offset (integer, decimal or hex string); applies only to the explicit original path.
    original_image_offset: Option<crate::FileOffset>,
    /// Original image's byte length (integer, decimal or hex string); requires original_image_offset.
    original_image_length: Option<crate::FileOffset>,
    /// UUID of the recorded module; original UUID, architecture and header base must agree.
    module: String,
    /// 1–256 non-overlapping explicit runtime ranges.
    ranges: Vec<RuntimeRangeArgs>,
    /// Comparison spans to skip; totals always cover every requested range.
    offset: Option<usize>,
    /// Span page size (default 100, at most 200).
    limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct BranchObservationArgs {
    /// Explicit hexadecimal start of a straight-line ARM64 window, at most 64 instructions.
    start: String,
    /// Explicit hexadecimal address of the indirect branch ending the window.
    at: String,
}

#[derive(serde::Deserialize, JsonSchema)]
struct PointerComparisonArgs {
    /// Explicit second capture path, opened fresh without an annotation sidecar.
    other: std::path::PathBuf,
    /// Explicit hexadecimal slot address in the current capture (analyst's "before").
    at: String,
    /// Explicit hexadecimal slot address in the second capture (analyst's "after").
    other_at: String,
}

#[derive(Serialize)]
struct RuntimeComparisonPage {
    #[serde(flatten)]
    comparison: crate::RuntimeComparison,
    spans_total: usize,
    offset: usize,
}

fn compare_runtime_page(project: &Project, args: RuntimeComparisonArgs) -> Result<RuntimeComparisonPage, ApiError> {
    let original_image = match (args.original_image_offset, args.original_image_length) {
        (Some(offset), length) => Some(rampage_loaders::ImageAt::new(offset.0, length.map(|length| length.0))),
        (None, Some(_)) => {
            return Err(ApiError::Invalid("original_image_length needs original_image_offset".to_owned()));
        }
        (None, None) => None,
    };
    if args.ranges.is_empty() || args.ranges.len() > 256 {
        return Err(ApiError::Invalid("select 1..256 runtime comparison ranges".to_owned()));
    }
    let ranges = args
        .ranges
        .iter()
        .map(|range| {
            let address = rampage_loaders::snapshot::address(&range.address)
                .map_err(|error| ApiError::Invalid(error.to_string()))?;
            Ok(crate::RuntimeRange { address, size: range.size })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let original = rampage_loaders::Binary::open_image(&args.original, original_image, Some(project.binary.arch))
        .map_err(|source| ApiError::Load { path: args.original, source })?;
    let mut comparison = project.compare_runtime_bytes(&args.module, &original, &ranges)?;
    let spans_total = comparison.spans.len();
    let offset = args.offset.unwrap_or(0).min(spans_total);
    comparison.spans = comparison.spans.into_iter().skip(offset).take(args.limit.unwrap_or(100).min(200)).collect();
    Ok(RuntimeComparisonPage { comparison, spans_total, offset })
}

#[derive(serde::Deserialize, JsonSchema)]
pub struct JumpTableArgs {
    pub at: String,
    /// Entry count (1–4096); a switch jump discovery resolved needs none.
    pub count: Option<usize>,
    /// Base for signed 32-bit relative entries; absent selects absolute 64-bit pointers.
    pub relative_base: Option<String>,
}

#[derive(serde::Deserialize, JsonSchema)]
pub struct DisassembleArgs {
    /// Start address or name; defaults to the entry point.
    pub at: Option<String>,
    /// Number of instructions (default 40, at most 1000).
    pub count: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
pub struct XrefsArgs {
    /// Address or name referenced.
    pub to: Option<String>,
    /// Function (address or name) making the references.
    pub from: Option<String>,
    /// Rows to skip.
    pub offset: Option<usize>,
    /// Most rows to return (default 100).
    pub limit: Option<usize>,
}

#[derive(serde::Deserialize, JsonSchema)]
pub struct RenameArgs {
    /// The address or current name to rename.
    pub at: String,
    /// The new name, an identifier not used elsewhere. Required unless `clear` is set.
    pub name: Option<String>,
    /// Remove the user's name instead of setting one.
    #[serde(default)]
    pub clear: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
pub struct CommentArgs {
    /// The address or name.
    pub at: String,
    /// The comment or C declaration. Required unless `clear` is set.
    pub text: Option<String>,
    /// Remove it instead of setting one.
    #[serde(default)]
    pub clear: bool,
}

#[derive(serde::Deserialize, JsonSchema)]
struct AnnotateBatchArgs {
    /// At most 1000 entries, each `at` plus `name`, `comment` or both.
    entries: Vec<crate::BatchEntry>,
}

#[derive(serde::Deserialize, JsonSchema)]
struct CheckNamesArgs {
    /// At most 1000 candidate names.
    names: Vec<String>,
}

/// The value an edit sets: `value`, or nothing with `clear`; exactly one must be given, so that a forgotten
/// argument never erases a name.
fn edit_value(value: Option<String>, clear: bool, what: &str) -> Result<Option<String>, ApiError> {
    match (value, clear) {
        (Some(value), false) => Ok(Some(value)),
        (None, true) => Ok(None),
        _ => Err(ApiError::Invalid(format!("pass either `{what}` or `clear: true`"))),
    }
}

/// A workflow report shrunk to fit a tool result.
fn fitted(report: Result<WorkflowReport, ApiError>) -> Result<WorkflowReport, ApiError> {
    report.map(|mut report| {
        report.fit(MAX_RESULT_CHARS);
        report
    })
}

/// Bytes the rows of one `xrefs` page take at most, leaving room in a result for its notes.
const MAX_XREF_ROWS_BYTES: usize = 48_000;

/// How many of `rows` fit in `room` JSON bytes, which it takes from; one row always fits an untouched page.
fn rows_that_fit(rows: &[Value], room: &mut usize) -> usize {
    let mut kept = 0;
    for row in rows {
        let cost = row.to_string().len() + 1;
        if cost > *room && (kept > 0 || *room < MAX_XREF_ROWS_BYTES) {
            break;
        }
        *room = room.saturating_sub(cost);
        kept += 1;
    }
    kept
}

/// Completes the JSON of an `xrefs` page: its code rows cut to what a result holds and, for `to`, the data words
/// holding that address. Those follow the code rows in one numbering, which `offset`, `limit` and `next_offset` page.
fn page_references(
    project: &Project,
    value: &mut Value,
    to: Option<u64>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<(), ApiError> {
    let invalid = |error: serde_json::Error| ApiError::Invalid(error.to_string());
    let (offset, limit) = (offset.unwrap_or(0), page_limit(limit).unwrap_or(DEFAULT_PAGE));
    let total = value["total"].as_u64().unwrap_or(0) as usize;
    let mut room = MAX_XREF_ROWS_BYTES;
    let mut shown = 0;
    if let Some(rows) = value["items"].as_array_mut() {
        shown = rows_that_fit(rows, &mut room);
        rows.truncate(shown);
    }
    let mut all = total;
    if let Some(address) = to {
        let code_done = offset.saturating_add(shown) >= total;
        let wanted = if code_done { limit.saturating_sub(shown) } else { 0 };
        let data = project.data_references(address, offset.saturating_sub(total), Some(wanted))?;
        // With no reference of either kind the notes say what was not counted or read.
        let says_more = |data: &crate::DataReferences| {
            total > 0 && (data.not_counted.is_some() || data.not_read.is_some() || data.total_is_lower_bound)
        };
        if let Some(mut data) = data.filter(|data| data.total > 0 || says_more(data)) {
            all += data.total;
            let rows: Vec<Value> =
                data.items.iter().map(serde_json::to_value).collect::<Result<_, _>>().map_err(invalid)?;
            let kept = rows_that_fit(&rows, &mut room);
            data.items.truncate(kept);
            shown += kept;
            let mut view = serde_json::to_value(&data).map_err(invalid)?;
            if data.total > 0 {
                view["note"] = Value::from(
                    "data words holding this address, not calls: xrefs to an `at` (or its object's start) finds the code \
                 that reads it. They are numbered after the code rows",
                );
            }
            value["data_references"] = view;
        }
    }
    let next = offset.saturating_add(shown);
    if shown > 0 && next < all {
        value["next_offset"] = Value::from(next);
    }
    Ok(())
}

pub(crate) fn page_limit(limit: Option<usize>) -> Option<usize> {
    Some(limit.unwrap_or(DEFAULT_PAGE).min(1000))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckClaimArgs {
    claims: Vec<Value>,
    timeout_ms: Option<u64>,
}

/// check_claim's input schema, written out compactly: the claim grammar is one description, and each claim is
/// read (strictly) by its kind.
fn check_claim_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "claims": {
                "type": "array",
                "items": {"type": "object", "required": ["kind"]},
                "description": "1-32 {kind, ...; not?: true}. returns {function, args, value|float|buffers, bits?, \
                    setup?}; computes {function, algorithm (crc32, crc16_arc, adler32, sha256, ...; {crc: {...}}) or \
                    expression (\"a*3+b\"), args (data/length/out roles, or names), samples?}; calls {function, \
                    callee, depth?, before?}; references {target|string, by?|only_by?}; constant {function, value}; \
                    region {start, end, algorithm?, stored?}; lock {function}; layout {type, member, offset?}."
            },
            "timeout_ms": {"type": ["integer", "null"], "description": "Default 60000."}
        },
        "required": ["claims"]
    })
}

fn check_claim_tool() -> Tool {
    Tool {
        group: Group::Core,
        name: "check_claim",
        description: "Experimental. Check claims before reporting them: verified, refuted (counterexample) or unknown \
                      (what would decide it), with evidence, method and confidence. Grammar: docs/claim-checking.md.",
        input_schema: check_claim_schema(),
        interactive: false,
        effect: Effect::None,
        reads_annotations: true,
        handler: Handler::Shared(Box::new(|project, input| {
            let args: CheckClaimArgs = arguments(input)?;
            let report = project.check_claims(&args.claims, args.timeout_ms).map_err(|error| error_chain(&error))?;
            serde_json::to_value(report).map(SharedResult::read).map_err(|error| error.to_string())
        })),
    }
}

/// Every tool, in the order the model sees them.
pub fn tools() -> Vec<Tool> {
    let mut tools = vec![
        tool(
            Group::Core,
            "batch",
            "Apply many checked annotations atomically, as one undo step. Each entry has operation (rename, comment, \
             signature, types or global), `at` (a name or numeric address string, resolved against the names before \
             the batch) and a required `value` (null clears). Anything invalid, conflicting or oversized writes \
             nothing. At most 1000 entries; split a batch whose receipt would pass 60000 JSON bytes. annotate_batch is \
             the simpler names-and-comments form. Never retry a committed batch automatically.",
            |project, args: AnnotationBatchArgs| annotation_batch_page(project, &args.entries),
        )
        .annotates(),
        tool(
            Group::Core,
            "transfer_annotations",
            "Carry the saved annotations of an analyzed build `from` over to this build. Functions are matched one-to-one, each with a method and confidence (see \
             min_confidence); ambiguous matches are reported, never guessed. Previews \
             by default; apply=true writes undoable batches with a findings-ledger provenance entry. `list` pages \
             transfers, matches, changed, added, removed or ambiguous functions.",
            |project, request: crate::TransferRequest| project.transfer_annotations(&request),
        )
        .annotates(),
        tool(
            Group::Core,
            "assemble",
            "Assemble text at `at` into proposed bytes for this target; nothing is patched. One instruction per \
             line, at most 64 instructions and 4096 output bytes. Supported: x86/x64 \
             register MOV/CMP and little-endian AArch64 MOV/MOVZ/CMP, NOP/RET and numeric branches. Labels, directives, memory operands, symbolic targets and other architectures are refused per \
             line. Returns bytes_hex and canonical_disassembly.",
            |project, request: crate::AssemblyRequest| project.assemble(&request),
        ),
        tool(
            Group::Core,
            "search",
            "Search the image. mode.kind: bytes (hex, nibble wildcards), text (literal/regex), immediate \
             (operand value), instruction (mnemonic/operand globs), references (target), \
             functions_referencing (address, string, import, constant) or field (functions reading/writing \
             [reg, #offset]), e.g. \
             {\"mode\":{\"kind\":\"functions_referencing\",\"reference\":{\"kind\":\"string\",\"text\":\"hello\"}}}. \
             offset/limit page hits; an early stop gives resume_at.",
            |project, request: crate::SearchRequest| project.search_page(&request),
        ),
        tool(
            Group::Diagnostics,
            "inspect_jump_table",
            "Validate immutable jump-table entries: an ARM64 table at `at`, or the table of the dispatch jump at \
             `at` (a switch discovery resolved, any architecture; ARM tbb/tbh/ldr pc/add pc). \
             Does not guess index ranges or CFG edges.",
            |project, args: JumpTableArgs| {
                project.inspect_jump_table(
                    project.resolve(&args.at)?,
                    args.count,
                    args.relative_base.as_deref().map(|base| project.resolve(base)).transpose()?,
                )
            },
        ),
        tool(
            Group::Core,
            "function_summary",
            "A function at a glance, not C: size, blocks, calls (named, imports marked), strings, data, constants and \
             notable instructions. view summary/code/full give the block graph instead, paged as whole rows \
             (block_offset, reference_offset, callee_offset; follow *_next_offset); code adds instructions.",
            |project, arguments: FunctionSummaryArgs| {
                let (at, thumb_note) = project.thumb_code_address(project.resolve(&arguments.at)?);
                let Some(view) = arguments.view else {
                    if arguments.block_offset != 0 {
                        return Err(ApiError::Invalid("block_offset pages a view: pass view too".into()));
                    }
                    let page =
                        crate::BriefPage { calls: arguments.callee_offset, references: arguments.reference_offset };
                    return project.function_brief_page(at, page).map(|value| with_note(value, thumb_note));
                };
                let summary = project.function_summary(at)?;
                let entry = summary.graph.address;
                let mut value = serde_json::to_value(summary).map_err(|error| ApiError::Invalid(error.to_string()))?;
                if view != ToolView::Full && value["references"]["total"].as_u64() > Some(1000) {
                    // The native summary keeps the first 1000 references; the compact views page and derive
                    // callees from all of them.
                    let all = project.xrefs(XrefQuery::From(entry), None, None)?;
                    value["references"] =
                        serde_json::to_value(all).map_err(|error| ApiError::Invalid(error.to_string()))?;
                }
                let pages = SummaryPages {
                    block_offset: arguments.block_offset,
                    reference_offset: arguments.reference_offset,
                    callee_offset: arguments.callee_offset,
                };
                project_function_summary(value, view, pages).map(|value| with_note(value, thumb_note))
            },
        ),
        tool(
            Group::Core,
            "decompile",
            "Decompile the function containing `at` to C (embedded Ghidra) with diagnostics. exact_entry=true \
             starts at exactly `at`, local context only (little-endian x86/x64/AArch64). `at` may be a list (C \
             only). Oversized views keep fewer evidence rows (counted); long C pages with `page`.",
            decompile_tool,
        ),
        tool(
            Group::Core,
            "evaluate_function",
            "Experimental. Run a function on arguments and return its result: use it for any \"what does f return \
             for X\" question instead of tracing C by hand. A p-code \
             interpreter over bundled Sleigh specs (x86/x86-64 with SSE/AVX2, AArch64, ARM/Thumb, MIPS, \
             PowerPC, RISC-V, Xtensa); nothing runs natively. Calls inside the image are followed; common C library \
             imports modelled. `result` (first) holds the value when it returned; `stop` says why it \
             ended. return_bits 32 reads a C int on 64-bit targets, 64 \
             a register pair on 32-bit ones.",
            |project, request: crate::evaluate::EvaluateRequest| {
                let report = serde_json::to_value(project.evaluate_function(&request)?)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?;
                // evaluate_function clears the Thumb bit on Cortex-M and Raw Thumb-2 only; say so where it did.
                let note = if crate::evaluate::thumb_bit_names_code(&project.binary) {
                    project.thumb_code_address(project.resolve(&request.at)?).1
                } else {
                    None
                };
                Ok(with_note(report, note))
            },
        ),
        check_claim_tool(),
        tool(
            Group::Core,
            "language_metadata",
            "Demangled symbols, Itanium vtables/RTTI, Objective-C selectors, classes, categories; Swift \
             metadata counts plus a page of swift=types|conformances|protocols (offset/limit); long lists cut.",
            |project, arguments: crate::language_page::LanguageMetadataArgs| {
                crate::language_page::language_metadata(&project.binary, arguments)
            },
        ),
        tool(
            Group::Core,
            "objc_sends",
            "Objective-C message sends (objc_msgSend family, objc_alloc) resolved on arm64 \
             and x86-64 Mach-O: selector, receiver class where statically evident and the implementations reached, \
             with confidence resolved, ambiguous, framework, candidates (unknown receiver: up to 8 implementations of \
             the selector), unknown_receiver or unknown_selector. Paged with offset/limit; summary counts every \
             selected send. xrefs and function_summary show the same edges with an `objc` field.",
            |project, arguments: ObjcSendsArgs| {
                if arguments.limit.is_some_and(|limit| !(1..=500).contains(&limit)) {
                    return Err(ApiError::Invalid("objc_sends limit must be 1..=500".to_owned()));
                }
                let at = arguments.at.as_deref().map(|at| project.resolve(at)).transpose()?;
                project.objc_sends(at, arguments.selector.as_deref(), arguments.offset, arguments.limit)
            },
        ),
        tool(
            Group::Core,
            "class_evidence",
            "C++ class evidence: named Itanium vtables, RTTI classes with direct bases (Itanium ones \
             with primary vtable slots), and MSVC vftables (class, subobject offset, slots); not layouts. Page with \
             rtti_class_offset/limit and vftable_offset/limit (follow *_next_offset); filter with \
             contains (class or base name; own names first) or method (a vtable slot).",
            |project, arguments: ClassEvidenceArgs| {
                use crate::cpp_exceptions::{ClassPage, MAX_LIMIT, MAX_RTTI_CLASS_LIMIT};
                let compact = arguments.compact.unwrap_or(false);
                let rtti_default = if compact { MAX_RTTI_CLASS_LIMIT } else { ClassPage::RTTI_CLASSES.limit };
                let vftable_default = if compact { MAX_LIMIT } else { ClassPage::VFTABLES.limit };
                project.class_evidence(
                    ClassPage {
                        offset: arguments.vftable_offset.unwrap_or(0),
                        limit: arguments.vftable_limit.unwrap_or(vftable_default),
                    },
                    ClassPage {
                        offset: arguments.rtti_class_offset.unwrap_or(0),
                        limit: arguments.rtti_class_limit.unwrap_or(rtti_default),
                    },
                    arguments.contains.as_deref(),
                    arguments.method.as_deref().map(|method| project.resolve(method)).transpose()?,
                    compact,
                )
            },
        ),
        tool(
            Group::Types,
            "import_debug_signatures",
            "Preview bounded embedded-DWARF signatures; apply=true persists them without replacing user signatures.",
            |project, arguments: DebugImportArgs| project.import_debug_signatures(arguments.apply),
        )
        .annotates(),
        tool(
            Group::Types,
            "import_debug_layouts",
            "Review the struct layouts and function signatures in embedded DWARF of an x86_64 GCC ELF, checked against \
             native layouts. The preview is read-only and returns review_sha256; apply=true with that exact hash from \
             a fresh preview applies the whole batch atomically, keeping analyst signatures (any change needs a new \
             preview). offset/limit page evidence only, never what is written: read later pages with apply=false and \
             no review_sha256. Producer evidence is not native layout proof. Undo works only in the same process.",
            import_debug_layout_page,
        )
        .annotates(),
        tool(
            Group::Types,
            "import_pdb_names",
            "Preview function names from an explicit `pdb` matching this PE's RSDS GUID and age; apply=true saves them \
             as one undo batch for unnamed functions only, keeping existing names. Names only: no types, signatures or \
             symbol servers. offset/limit page details; apply always acts on the whole import, so read later pages \
             without apply.",
            import_pdb_page,
        )
        .annotates(),
        tool(
            Group::Detection,
            "build_signatures",
            "Build a library-function signature database from this binary's named functions and write it to `output`: \
             run it on a binary with symbols, then identify_functions on a stripped one. Functions whose masked bodies \
             collide also get callee keys. A static library as path (.a, MSVC .lib, a universal .a with arch) \
             builds from all its objects, adding patterns that leave out exactly the bytes relocations patch. \
             fuzzy_request builds a separate fuzzy database instead, for identify_functions' fuzzy_database.",
            |project, arguments: SignatureBuildArgs| {
                if let Some(request) = &arguments.fuzzy_request {
                    let report = project.build_fuzzy_signature_file(std::path::Path::new(request))?;
                    let database = report.database.as_ref().ok_or_else(|| {
                        ApiError::Invalid(
                            "no selected source bodies passed the fuzzy evidence gate; no database written".to_owned(),
                        )
                    })?;
                    let bytes = database.save_json().map_err(|error| ApiError::Invalid(error.to_string()))?;
                    std::fs::write(&arguments.output, bytes)
                        .map_err(|error| ApiError::Invalid(format!("cannot write {}: {error}", arguments.output)))?;
                    return Ok(serde_json::json!({
                        "fuzzy_references":report.references,
                        "rejected":report.rejected.len(),
                        "suggestions_only":true,
                        "output":arguments.output,
                    }));
                }
                let database = project.build_signatures();
                std::fs::write(&arguments.output, database.to_json())
                    .map_err(|error| ApiError::Invalid(format!("cannot write {}: {error}", arguments.output)))?;
                Ok(serde_json::json!({
                    "signatures": database.len(),
                    "callee_keys": database.callee_keys(),
                    "output": arguments.output,
                }))
            },
        ),
        tool(
            Group::Detection,
            "identify_functions",
            "Name library functions in a stripped binary by signature. Databases apply first match winning: `database` \
             (.pat, .json or native .gz), then loaded data packs, then the bundled corpus for the architecture and, \
             for firmware (Cortex-M Raw, static ELF executables), the embedded firmware set; no_bundled=true leaves \
             out the bundled ones (needs a database or a pack). Each match's `source` names its database. Bodies that \
             collide are told apart by the names of their callees. apply=true saves names for still-unnamed functions \
             from ALL matches, whatever the page: offset/limit page details only (default 100, 1..256) and \
             matched/applied are whole totals, so read later pages with apply=false. `warnings` names packs that did \
             not load. fuzzy_database with fuzzy_request adds separate read-only fuzzy suggestions.",
            identify_page,
        )
        .annotates(),
    ];
    // The workflow registry's tools, at the place in the order models have always seen them.
    tools.extend(WORKFLOWS.iter().map(|&workflow| workflow_tool(workflow)));
    tools.extend([
        tool(
            Group::Diagnostics,
            "entry_diagnostics",
            "Sample one entry at `at`, or up to 64 entries that metadata declares, with origins and bounded local \
             decode evidence, without whole-program discovery. Decoding does not prove a function. offset/limit page \
             the entries.",
            |project, args: EntryDiagnosticsArgs| {
                let limit = args.limit.unwrap_or(64);
                if !(1..=64).contains(&limit) {
                    return Err(ApiError::Invalid("entry diagnostic limit must be 1..64".to_owned()));
                }
                entry_diagnostics_page(
                    project.entry_diagnostics(args.at.as_deref().map(|at| project.resolve(at)).transpose()?)?,
                    args.offset.unwrap_or(0),
                    limit,
                )
            },
        ),
        tool(
            Group::Diagnostics,
            "analysis_diagnostics",
            "Decode coverage and evidence of unreliable static code, with explicit limitations. \
             Does not assert encryption.",
            |project, args: DiagnosticsArgs| project.analysis_diagnostics(args.include_discovery),
        ),
        tool(
            Group::Detection,
            "capabilities",
            "Likely behaviors (networking, process creation and injection, anti-debugging, cryptography, \
             filesystem/registry, input capture, device and sysfs control) inferred from imports and strings. Triage evidence, not proof \
             the behavior executes.",
            |project, _: Nothing| Ok(project.capabilities()),
        ),
        tool(
            Group::Detection,
            "lock_mechanisms",
            "Explain what can make a device refuse a repair (experimental): signature/MAC checks, challenge-response, \
             chip-ID binding, anti-rollback, debug/readout and fuse locks, each with what is checked, the data \
             consulted, the decision site and each path's effect (register roles need import_svd).",
            |project, args: LockMechanismsArgs| {
                project.lock_mechanisms(&crate::LockQuery {
                    category: args.category,
                    offset: args.offset.unwrap_or(0),
                    limit: args.limit.unwrap_or(0),
                })
            },
        ),
        tool(
            Group::DotNet,
            "dotnet_metadata",
            "A .NET assembly's identity and one page chosen by `list`: types (methods, properties and events with \
             signatures), pinvokes (DLL and export), attributes (decoded values; parent_token selects a target) or \
             resources (metadata and offsets; payloads are not read). Filter with contains; page with offset/limit. \
             Method bodies are CIL: read them with dotnet_il, not decompile or disassemble. Returns null for a native \
             image.",
            |project, args: DotNetArgs| {
                let query = crate::DotNetQuery {
                    list: args.list,
                    contains: args.contains,
                    parent_token: args.parent_token,
                    offset: args.offset,
                    limit: page_limit(args.limit),
                };
                project.dotnet_metadata(&query)
            },
        ),
        tool(
            Group::DotNet,
            "dotnet_il",
            "For a managed (.NET) assembly: the CIL of one method, ILDasm style (`IL_0000: ldarg.0`), with call, \
             field and type tokens resolved to names and signatures, `ldstr` literals escaped, branch and switch \
             targets as IL_xxxx labels, the local variable types and the exception clauses (try/handler/filter \
             ranges, catch type). `method` is a MethodDef token (`0x0600000d`) or `Namespace.Type::Name`; an \
             overloaded name is refused with each overload's token and signature. Instructions are paged with \
             offset/limit (offset counts instructions), or start at an IL label with `at` (`IL_0042`); bytes that \
             are no opcode show as `.byte`. Returns null for a native image.",
            |project, args: DotNetIlArgs| {
                let at = args.at.as_deref().map(crate::parse_il_offset).transpose().map_err(ApiError::Invalid)?;
                let query = crate::DotNetIlQuery {
                    method: args.method,
                    offset: args.offset,
                    limit: page_limit(args.limit),
                    at,
                };
                project.dotnet_il(&query)
            },
        ),
        tool(
            Group::Formats,
            "build_info",
            "Build metadata the toolchain embedded. go: the `go version -m` record (Go version, main module, \
             dependencies with replacements, build settings such as GOOS/GOARCH and vcs.revision), checked against the \
             pclntab. rust: the cargo-auditable dependency list (packages with versions and sources). Each is null \
             when absent, else present or unreadable with a reason. offset/limit page go.deps and rust.packages \
             independently. Self-reported by the build, not verified against the code.",
            |project, args: BuildInfoArgs| {
                let query = crate::BuildInfoQuery { offset: args.offset, limit: page_limit(args.limit) };
                project.build_info(&query)
            },
        ),
        tool(
            Group::Formats,
            "pe_resources",
            "PE resource leaves (type, name, language, RVA, size, code page, file offset) with counts per type. \
             RT_VERSION is decoded (fixed file info, StringFileInfo pairs) and RT_MANIFEST returned as text with \
             requestedExecutionLevel; other payloads (icons, dialogs, string tables, RCDATA) are located, not \
             interpreted. Filter with type (RT_VERSION, 16, or a string name); offset/limit page the leaves. Returns \
             null for a non-PE image.",
            |project, args: PeResourcesArgs| {
                let query = crate::PeResourcesQuery {
                    type_filter: args.r#type,
                    offset: args.offset,
                    limit: page_limit(args.limit),
                };
                project.pe_resources(&query)
            },
        ),
        tool(
            Group::Formats,
            "exception_handlers",
            "Experimental. MSVC C++ and SEH exception tables of an x86/x64/ARM64 PE (__CxxFrameHandler3/4 FuncInfo; \
             scope tables of __C_specific_handler and x86 _except_handler3/4): per function, try blocks with each \
             catch's type and funclet, cleanups (FH4: the destructor and its object's frame offset) and SEH scopes; \
             list=throws pages _ThrowInfo records. `function` keeps one function's tables, paged by detail_offset; offset/limit page rows (default 50).",
            |project, arguments: ExceptionHandlerArgs| {
                let function = arguments.function.as_deref().map(|text| project.resolve(text)).transpose()?;
                project.exception_handlers(
                    arguments.list.unwrap_or_default(),
                    function,
                    arguments.offset.unwrap_or(0),
                    arguments.detail_offset.unwrap_or(0),
                    arguments.limit.unwrap_or(crate::cpp_exceptions::DEFAULT_LIMIT),
                )
            },
        ),
        tool(
            Group::Formats,
            "pe_load_config",
            "PE load config directory (32/64-bit, read within its own Size): security cookie, SafeSEH handlers (x86), \
             CFG flags, check/dispatch pointers and table counts, other guard tables, CET flags from the debug \
             directory, and findings where DllCharacteristics and the load config disagree (CFG declared but not \
             instrumented, x86 without SafeSEH). Returns null for a non-PE image.",
            |project, _: Nothing| project.pe_load_config(),
        ),
        tool(
            Group::Detection,
            "detect_tools",
            "Identify the packer, compiler, protector, cryptor, installer, linker or runtime that produced the binary, \
             from bundled heuristic signatures (rampage's and converted Detect It Easy rules), loaded data packs' PeID \
             signatures and an optional user `peid` database. Each detection lists its sources and any versions. \
             Returns {detections, warnings}; confidence is a signal, not proof.",
            |project, args: DetectToolsArgs| {
                let peid = match &args.peid {
                    Some(path) => {
                        Some(crate::read_bounded(std::path::Path::new(path), crate::MAX_PEID_BYTES, "PeID database")?)
                    }
                    None => None,
                };
                project.detect_tools(peid.as_deref())
            },
        ),
        tool(
            Group::Detection,
            "yara_scan",
            "Compile the given YARA rule source and scan the binary's image bytes, returning matching rules with \
             their tags, metadata and bounded matched-string offsets. Rules are user-supplied; the rules of loaded \
             data packs (see list_packs) run too, in a namespace named after their pack. Returns {matches, \
             warnings}: warnings name data packs or pack rule files that did not load. include statements are \
             refused.",
            |project, args: YaraArgs| {
                let matches = match &args.rules {
                    Some(rules) => project.yara_scan(rules)?,
                    None => project.yara_scan_packs()?,
                };
                Ok(YaraScan { matches, warnings: project.packs().problems_for("yara") })
            },
        ),
        tool(
            Group::Detection,
            "capa_detect",
            "Evaluate a directory of Mandiant capa rules, plus those of loaded data packs (see list_packs), against \
             the binary's imports, exports and strings, returning the behaviors whose file-scope features match. A \
             partial capa evaluator (no disassembly features); triage evidence, not proof. Returns \
             {capabilities, warnings}: warnings name data packs or pack rule sets that did not load.",
            |project, args: CapaArgs| {
                let capabilities = match &args.rules_dir {
                    Some(directory) => project.detect_capa(std::path::Path::new(directory))?,
                    None => project.detect_capa_packs()?,
                };
                Ok(CapaScan { capabilities, warnings: project.packs().problems_for("capa") })
            },
        ),
        tool(
            Group::Runtime,
            "observe_pointer",
            "Observe one captured pointer slot, including writable memory; never inserts a call or discovery edge.",
            |project, args: At| project.observe_pointer(project.resolve(&args.at)?),
        ),
        tool(
            Group::Runtime,
            "compare_pointer_observations",
            "Compare raw pointer words at explicitly paired slots in two captures. Analyst-ordered before/after \
             observations, not verified chronology, process identity or proven flow; opens no sidecars.",
            |project, args: PointerComparisonArgs| {
                let address = |text: &str| {
                    rampage_loaders::snapshot::address(text).map_err(|error| ApiError::Invalid(error.to_string()))
                };
                let before_slot = address(&args.at)?;
                let after_slot = address(&args.other_at)?;
                let after = project.open_peer(&args.other)?;
                project.compare_pointer_observations(before_slot, &after, after_slot)
            },
        )
        .without_annotations(),
        tool(
            Group::Runtime,
            "compare_runtime_bytes",
            "Compare explicit captured ranges with a UUID-matched original Mach-O. original_image_offset and optional \
             original_image_length select an image inside the explicit original path, using the capture's \
             architecture. Paginated spans, full-range totals; no annotation transfer or claim of recovered flow. \
             Opens no sidecars or recorded module paths.",
            compare_runtime_page,
        )
        .without_annotations(),
        tool(
            Group::Runtime,
            "observe_indirect_branch",
            "Link an explicitly selected ARM64 indirect branch window to a captured pointer slot. \
             Bounded conditional decoding evidence, not executed or proven flow; no discovery or annotations.",
            |project, args: BranchObservationArgs| {
                let address = |text: &str| {
                    rampage_loaders::snapshot::address(text).map_err(|error| ApiError::Invalid(error.to_string()))
                };
                project.observe_indirect_branch(address(&args.start)?, address(&args.at)?)
            },
        )
        .without_annotations(),
        tool(
            Group::Core,
            "binary_info",
            "Format, architecture, entry point, segments, sections and other image metadata. view summary gives row \
             lists as counts; full (default) refuses when oversized. On a Raw project `raw` reports the mapping \
             evidence (regions, vector table, pointer tables, scatter-load copies, base_check), long lists cut, counted.",
            |project, args: ViewArgs| {
                let value =
                    serde_json::to_value(project.summary()).map_err(|error| ApiError::Invalid(error.to_string()))?;
                project_tool_view(value, ToolViewKind::BinaryInfo, args.view)
            },
        ),
        tool(
            Group::Core,
            "triage",
            "Hashes, entropy, format details (build time, libraries, hardening), overlay and hints of packing.",
            |project, _: Nothing| Ok(project.triage().clone()),
        ),
        tool(
            Group::Core,
            "list_functions",
            "Discovered functions by address with size, blocks and instructions. Filter with name_contains or \
             from..to; page with offset/limit (default 100). unexplored_code: regions judged encrypted or packed, \
             with entry points in them.",
            |project, mut query: FunctionsQuery| {
                query.limit = page_limit(query.limit);
                project.functions_page(&query)
            },
        ),
        tool(
            Group::Core,
            "disassemble",
            "Disassemble `count` instructions from an address or name (default the entry point), with bytes, control \
             flow and annotations; ARM and AArch64 rows add immediates_hex. view summary omits text and bytes. An \
             oversized listing refuses: lower count.",
            |project, arguments: ViewedDisassembleArgs| {
                let count = arguments.listing.count.unwrap_or(crate::DEFAULT_INSTRUCTIONS).min(1000);
                // A Thumb pointer's bit 0 is no instruction boundary: list from the code it points at.
                let (at, thumb_note) = match arguments.listing.at.as_deref() {
                    Some(at) => {
                        let (address, note) = project.thumb_code_address(project.resolve(at)?);
                        (Some(format!("{address:#x}")), note)
                    }
                    None => (None, None),
                };
                let value = serde_json::to_value(project.disassemble(at.as_deref(), count)?)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?;
                project_tool_view(value, ToolViewKind::Disassemble, arguments.view)
                    .map(|value| with_note(value, thumb_note))
            },
        ),
        tool(
            Group::Core,
            "function_graph",
            "Control-flow graph of the function containing an address or name: blocks with disassembly and edges \
             (unconditional, taken, not_taken, switch) indexing them. A noreturn call (listed or inferred) ends its \
             block. full (default) refuses when oversized; summary and code page whole blocks with their edges \
             (block_offset; follow blocks_next_offset). reach_depth: transitive callees and imports instead.",
            |project, arguments: FunctionGraphArgs| {
                let (at, thumb_note) = project.thumb_code_address(project.resolve(&arguments.at)?);
                if let Some(depth) = arguments.reach_depth {
                    if arguments.view != ToolView::Full || arguments.block_offset != 0 {
                        return Err(ApiError::Invalid(
                            "reach_depth replaces the graph: pass it without view or block_offset".into(),
                        ));
                    }
                    let r#virtual = match arguments.r#virtual.as_deref() {
                        None | Some("all") => crate::ReachVirtual::All,
                        Some("own_class") => crate::ReachVirtual::OwnClass,
                        Some("none") => crate::ReachVirtual::None,
                        Some(table) => crate::ReachVirtual::Vtable(
                            crate::search::bare_search_value(&Value::String(table.to_owned()))
                                .ok()
                                .flatten()
                                .and_then(|value| match value {
                                    crate::search::SearchValue::Unsigned(address) => Some(address),
                                    crate::search::SearchValue::Signed(_) => None,
                                })
                                .ok_or_else(|| {
                                    ApiError::Invalid(format!(
                                        "virtual {table:?} is none of all, own_class, none or a vtable address \
                                         (slot 0, as class_evidence rtti_classes `vtable` gives it)"
                                    ))
                                })?,
                        ),
                    };
                    let options = crate::ReachOptions {
                        max_depth: depth,
                        offset: arguments.offset.unwrap_or(0),
                        limit: arguments.limit.unwrap_or(crate::graph::DEFAULT_REACH_LISTED_FUNCTIONS),
                        r#virtual,
                    };
                    let value = serde_json::to_value(project.function_reach_with(at, options)?)
                        .map_err(|error| ApiError::Invalid(error.to_string()))?;
                    return Ok(with_note(value, thumb_note));
                }
                if arguments.offset.is_some() || arguments.limit.is_some() || arguments.r#virtual.is_some() {
                    return Err(ApiError::Invalid("offset, limit and virtual page a reach: pass reach_depth".into()));
                }
                let value = serde_json::to_value(project.function_graph(at)?)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?;
                project_function_graph(value, arguments.view, arguments.block_offset)
                    .map(|value| with_note(value, thumb_note))
            },
        ),
        tool(
            Group::Core,
            "xrefs",
            "Cross-references: `to` for who calls or reads an address (data_references: data words holding it), \
             `from` for what a function references. Paged; call rows carry register args set in their block.",
            |project, arguments: XrefsArgs| {
                let mut notes = Vec::new();
                let query = match (arguments.to, arguments.from) {
                    (Some(to), None) => project.xref_query_to(&to)?,
                    (None, Some(from)) => {
                        let (address, note) = project.thumb_code_address(project.resolve(&from)?);
                        notes.extend(note);
                        XrefQuery::From(address)
                    }
                    _ => return Err(ApiError::Invalid("pass exactly one of `to` and `from`".to_owned())),
                };
                let query = match query {
                    // An odd code pointer names the function below it, whose references carry the bare address.
                    XrefQuery::To(address) => match project.function_pointed_at(address) {
                        Some(function) if function != address && project.xrefs(query, None, Some(0))?.total == 0 => {
                            notes.push(format!(
                                "{address:#x} is the code pointer (ISA bit set) to the function at {function:#x}, \
                                 whose references these are"
                            ));
                            XrefQuery::To(function)
                        }
                        _ => query,
                    },
                    _ => query,
                };
                let page = project.xrefs(query, arguments.offset, page_limit(arguments.limit))?;
                let to = if let XrefQuery::To(address) = query { Some(address) } else { None };
                if let Some(address) = to.filter(|_| page.total == 0) {
                    notes.extend(project.xrefs_to_empty_notes(address)?);
                }
                let calls: Vec<u64> = page
                    .items
                    .iter()
                    .filter(|row| row.kind == rampage_analysis::discover::XrefKind::Call)
                    .map(|row| row.from)
                    .collect();
                // Call rows carry no arguments when they cannot be read; the note says why.
                let arguments_by_site = match project.call_arguments(&calls) {
                    Ok(arguments) => arguments,
                    Err(error) => {
                        notes.push(format!("call args were not read: {error}"));
                        Default::default()
                    }
                };
                let invalid = |error: serde_json::Error| ApiError::Invalid(error.to_string());
                let mut value = serde_json::to_value(page).map_err(invalid)?;
                if let Some(items) = value["items"].as_array_mut() {
                    for item in items {
                        let site = item["from"]
                            .as_str()
                            .and_then(|from| u64::from_str_radix(from.trim_start_matches("0x"), 16).ok());
                        if item["kind"] == "call"
                            && let Some(arguments) = site.and_then(|site| arguments_by_site.get(&site))
                        {
                            item["args"] = serde_json::to_value(arguments).map_err(invalid)?;
                        }
                    }
                }
                if calls.len() > crate::call_arguments::MAX_ARGUMENT_SITES {
                    notes.push(format!(
                        "args are read for the first {} call rows only",
                        crate::call_arguments::MAX_ARGUMENT_SITES
                    ));
                }
                page_references(project, &mut value, to, arguments.offset, arguments.limit)?;
                if !notes.is_empty() {
                    value["notes"] = Value::from(notes);
                }
                Ok(value)
            },
        ),
        tool(
            Group::Core,
            "list_strings",
            "Printable strings with their addresses. Filter with `contains` (a list matches any; match_address is \
             where) or `kind`; paginated. A Go run (not NUL-terminated) referenced at several addresses carries a note and a \
             match its go_literal bounds: use those, never count offsets by hand.",
            |project, mut query: StringsQuery| {
                query.limit = page_limit(query.limit);
                Ok(project.string_rows(&query))
            },
        ),
        tool(
            Group::Core,
            "list_imports",
            "Imported functions with their libraries and import slots. Filter with `contains`; paginated.",
            |project, mut query: ListQuery| {
                query.limit = page_limit(query.limit);
                Ok(project.imports(&query))
            },
        ),
        tool(
            Group::Core,
            "list_exports",
            "Exported symbols with their addresses. Filter with `contains`; paginated.",
            |project, mut query: ListQuery| {
                query.limit = page_limit(query.limit);
                Ok(project.exports(&query))
            },
        ),
        tool(
            Group::Core,
            "rename",
            "Name a function or address. Names show everywhere and are saved beside the binary; record what you \
             learn as you go.",
            |project, arguments: RenameArgs| {
                let name = edit_value(arguments.name, arguments.clear, "name")?;
                project.rename(project.resolve(&arguments.at)?, name.as_deref())
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "import_debug_types",
            "Preview checked project-library types and scalar/pointer function signatures from embedded DWARF or an \
             explicit identity-matched `pdb`, compared with native target layouts; unknown and unsupported parts stay \
             explicit. apply=true with the whole-plan review_sha256 from a fresh preview commits the batch atomically; \
             paging never selects what is written.",
            |project, args: ImportDebugTypesArgs| {
                let request = crate::DebugTypesRequest {
                    pdb: args.pdb.map(std::path::PathBuf::from),
                    types: args.types,
                    apply: args.apply,
                    review_sha256: args.review_sha256,
                    offset: args.offset.unwrap_or(0),
                    limit: args.limit.unwrap_or(DEFAULT_PAGE),
                };
                let result = project
                    .import_debug_types_with_preflight(&request, |result| debug_types_view(result).map(|_| ()))?;
                debug_types_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "import_svd",
            "Import a CMSIS-SVD peripheral map (preview unless apply; replaces an earlier import, one undo step). \
             Decompiled MMIO then reads `TIMER0.CR = uVar1 | 0x21; /* CR: EN|MODE=... */`; \
             disassembly, xrefs and evaluate_function faults name registers, and PERIPH or PERIPH.REG works as an \
             address.",
            |project, args: ImportSvdArgs| {
                project.import_svd(&crate::ImportSvdRequest { svd: args.svd.into(), apply: args.apply })
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "peripheral_access",
            "Imported peripherals with access counts, or one peripheral's registers with bit fields and the \
             functions reading/writing each (constant-address loads/stores). Paginated.",
            |project, args: PeripheralAccessArgs| {
                project.peripheral_access(&crate::PeripheralAccessQuery {
                    peripheral: args.peripheral,
                    offset: args.offset.unwrap_or(0),
                    limit: page_limit(args.limit).unwrap_or(DEFAULT_PAGE),
                })
            },
        ),
        tool(
            Group::Types,
            "peripheral_map",
            "Firmware peripheral map from loads/stores (no SVD needed): device-space blocks with the offsets read or \
             written and the functions touching them, or by_function. Filter by function or start/end. `from` gives \
             the blocks each call of a function reaches, in call order (boot order from Reset); `vectors` lists the \
             Cortex-M vector table. Paginated.",
            |project, args: PeripheralMapArgs| {
                let limit = args.limit.unwrap_or(16).min(1000);
                let offset = args.offset.unwrap_or(0);
                if args.vectors {
                    if args.function.is_some() || args.from.is_some() || args.start.is_some() || args.end.is_some() {
                        return Err(ApiError::Invalid(
                            "vectors lists the whole vector table: drop function, from, start and end".into(),
                        ));
                    }
                    let report = project.vector_table_report(offset, args.limit.unwrap_or(100).min(1000))?;
                    return serde_json::to_value(report).map_err(|error| ApiError::Invalid(error.to_string()));
                }
                if args.from.is_some() && (args.function.is_some() || args.by_function) {
                    return Err(ApiError::Invalid("from lists one function's calls: drop function and by_function".into()));
                }
                let address = |text: Option<String>| text.map(|text| project.resolve(&text)).transpose();
                let code = |text: Option<String>| {
                    address(text).map(|found| found.map(|at| project.thumb_code_address(at).0))
                };
                let report = project.map_peripherals(&crate::PeripheralMapQuery {
                    function: code(args.function)?,
                    start: address(args.start)?,
                    end: address(args.end)?,
                    by_function: args.by_function,
                    from: code(args.from)?,
                    offset,
                    limit,
                })?;
                serde_json::to_value(report).map_err(|error| ApiError::Invalid(error.to_string()))
            },
        ),
        tool(
            Group::Types,
            "propagate_types",
            "Preview, or apply, type candidates carried across direct calls with their provenance. Analyst signatures, \
             variables and globals win and conflicts stay explicit; applied hints are separate lower-priority, \
             undoable annotations.",
            |project, args: PropagateTypesArgs| {
                let request = crate::PropagationRequest {
                    address: project.resolve(&args.at)?,
                    apply: args.apply,
                    max_functions: args.max_functions.unwrap_or(16),
                    max_candidates: args.max_candidates.unwrap_or(128),
                };
                let result =
                    project.propagate_types_with_preflight(&request, |result| data_typing_view(result).map(|_| ()))?;
                data_typing_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "function_frame",
            "One function's locals and parameters with current names, types and complete storage, plus static \
             stack-access and register-preservation candidates (include_tracker). Paged. edit_variable renames or \
             retypes one.",
            |project, args: FunctionFrameArgs| {
                data_typing_view(&project.function_frame(
                    project.resolve(&args.at)?,
                    &crate::FrameQuery {
                        offset: args.offset.unwrap_or(0),
                        limit: args.limit.unwrap_or(64),
                        include_tracker: args.include_tracker.unwrap_or(true),
                    },
                )?)
            },
        ),
        tool(
            Group::Types,
            "apply_data_type",
            "Type a data range: a native element type with optional array count, or a string encoding with byte \
             length. Typed globals feed decompilation and read_data renders the fields; bytes are not changed. \
             Undoable; conflicts refuse.",
            |project, args: ApplyDataTypeArgs| {
                let request = crate::ApplyDataTypeRequest {
                    type_name: args.type_name,
                    count: args.count,
                    encoding: args.encoding.map(DataEncodingInput::native),
                    byte_length: args.byte_length,
                    clear: args.clear,
                };
                let result =
                    project.apply_data_type_with_preflight(project.resolve(&args.at)?, &request, |result| {
                        data_typing_view(result).map(|_| ())
                    })?;
                data_typing_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "apply_enum",
            "Show one decoded immediate operand as a named enum value in disassembly; raw bytes and text are kept. \
             Unsupported operands, missing types and changed bytes refuse. Undoable.",
            |project, args: ApplyOperandTypeArgs| {
                let request = crate::ApplyOperandTypeRequest {
                    operand: args.operand,
                    type_name: args.type_name,
                    clear: args.clear,
                };
                let result = project.apply_enum_with_preflight(project.resolve(&args.at)?, &request, |result| {
                    data_typing_view(result).map(|_| ())
                })?;
                data_typing_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "apply_offset",
            "Show a base-register displacement operand as a named struct field, asserting the base's type (type_name). \
             PC-relative, indexed and negative operands refuse. Undoable.",
            |project, args: ApplyOperandTypeArgs| {
                let request = crate::ApplyOperandTypeRequest {
                    operand: args.operand,
                    type_name: args.type_name,
                    clear: args.clear,
                };
                let result = project.apply_offset_with_preflight(project.resolve(&args.at)?, &request, |result| {
                    data_typing_view(result).map(|_| ())
                })?;
                data_typing_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "read_data",
            "Read a bounded data window of the image or a snapshot with its typed fields, array elements and strings \
             (from apply_data_type), keeping raw bytes, backing status and byte order. points_to: a \
             pointer's target and first words.",
            |project, args: ReadDataArgs| {
                let report =
                    project.read_data(&crate::TypedDataQuery { address: project.resolve(&args.at)?, size: args.size })?;
                let zero_fill: Vec<(u64, u64)> = report
                    .raw
                    .spans
                    .iter()
                    .filter(|span| span.status == crate::DataStatus::ZeroFill)
                    .map(|span| (span.address, span.address.saturating_add(span.size as u64)))
                    .collect();
                let initialised: Vec<(u64, u64)> = report
                    .raw
                    .spans
                    .iter()
                    .filter(|span| {
                        span.status == crate::DataStatus::Stored && span.permissions.is_some_and(|perms| perms.write)
                    })
                    .map(|span| (span.address, span.address.saturating_add(span.size as u64)))
                    .collect();
                let mut value = data_typing_view(&report)?;
                if !zero_fill.is_empty() {
                    runtime_writers_view(project, &mut value, &zero_fill)?;
                } else if !initialised.is_empty() {
                    initial_values_view(project, &mut value, &initialised)?;
                }
                let room = MAX_RESULT_CHARS.saturating_sub(value.to_string().len() + 1024);
                project.add_pointer_targets(&report.raw, &mut value, room)?;
                Ok(value)
            },
        ),
        tool(
            Group::Types,
            "declare_types",
            "Declare named struct/union/enum/typedef/function-pointer types in the project library, from declarations \
             or an inline C header with bundled profiles (c, posix-linux, win32), and report their native layouts. No \
             file includes or host preprocessor. Undoable; replace swaps existing units.",
            |project, args: DeclareTypesArgs| {
                let request = crate::DeclareTypesRequest {
                    declarations: args.declarations,
                    header: args.header,
                    profiles: args.profiles,
                    packing: args.packing,
                    replace: args.replace,
                };
                let result =
                    project.declare_types_with_preflight(&request, |result| type_library_view(result).map(|_| ()))?;
                type_library_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "list_types",
            "List the project library's named types, paged; get_type gives one type's fields and offsets. On a Go \
             binary whose library is empty (or source=go), lists the Go types recovered from runtime type metadata \
             (source go_runtime), stripped binaries included.",
            list_types,
        ),
        tool(
            Group::Types,
            "get_type",
            "One named type: size, alignment, fields with offsets, aliases, enum values and function-pointer detail. \
             Without a library entry (or source=dwarf) it reads the producer layout from embedded DWARF, importing \
             nothing (distinct definitions give ambiguous=true); on a stripped Go binary, from Go runtime type \
             metadata (source go_runtime). Answer 'which member is at offset X' with byte_offset and 'where is a.b' \
             with member, in one call.",
            |project, args: TypeNameArgs| get_type(project, args),
        ),
        tool(
            Group::Types,
            "delete_type",
            "Delete a project type declaration; refuses while declarations, globals, signatures or locals depend on \
             it. A multi-name group needs definition_group=true. Undoable.",
            |project, args: DeleteTypeArgs| {
                let check = |result: &crate::TypeLibraryEdit| type_library_view(result).map(|_| ());
                let result = if args.definition_group {
                    project.delete_type_group_with_preflight(&args.name, check)?
                } else {
                    project.delete_type_with_preflight(&args.name, check)?
                };
                type_library_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "edit_variable",
            "Rename or retype one decompiler local or parameter, chosen by its current display name or its returned \
             storage; returns the refreshed C in the same call. Persists by storage, undoable. Single register or \
             stack storage and same-size scalar or pointer types only; declare named structs with set_types first. Set \
             name/data_type or clear_name/clear_type.",
            |project, args: EditVariableArgs| {
                let request = crate::VariableEditRequest {
                    variable: args.variable,
                    storage: args.storage.map(VariableStorageInput::native).transpose()?,
                    name: args.name,
                    data_type: args.data_type,
                    clear_name: args.clear_name,
                    clear_type: args.clear_type,
                };
                let result = project.edit_variable_with_preflight(project.resolve(&args.at)?, &request, |result| {
                    variable_edit_view(result).map(|_| ())
                })?;
                variable_edit_view(&result)
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "set_signature",
            "Persist one C function signature at an address; use sized types and an optional calling convention.",
            |project, arguments: CommentArgs| {
                let text = edit_value(arguments.text, arguments.clear, "text")?;
                project.set_signature(project.resolve(&arguments.at)?, text.as_deref())
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "recover_classes",
            "Give C++ (or any) objects one shared structure per class across a stripped binary. Groups parameters \
             holding the same object (passed unchanged to a direct callee, or `this` of methods one RTTI vtable \
             lists, or `this` of a constructor storing its vtable; two RTTI classes stay apart) and merges the \
             fields each function reads or writes into one layout, named after the RTTI class (`rtti` true) or \
             aclass_<entry>_<register>; fields used as pointers are typed so (`points_to` the class a field's \
             value is passed to), the one called through is the vtable pointer; the size is the one `operator new` \
             gives the class's objects most often, when it is named. Decompiles every function of up to 1,000 \
             instructions first (each within 5 s; `timed_out` counts the rest), which takes a while on a large binary. apply=true writes \
             the groups as one undoable batch, replacing earlier ones; decompile then types each grouped parameter \
             with its class.",
            |project, args: RecoverClassesArgs| project.recover_classes(args.apply),
        )
        .annotates(),
        tool(
            Group::Types,
            "set_types",
            "Persist C typedef/struct/union/enum declarations; sized types, no comments or preprocessor directives.",
            |project, arguments: CommentArgs| {
                let text = edit_value(arguments.text, arguments.clear, "text")?;
                project.set_types(project.resolve(&arguments.at)?, text.as_deref())
            },
        )
        .annotates(),
        tool(
            Group::Types,
            "set_global",
            "Persist a named C data declaration at a mapped non-code address.",
            |project, arguments: CommentArgs| {
                let text = edit_value(arguments.text, arguments.clear, "text")?;
                project.set_global(project.resolve(&arguments.at)?, text.as_deref())
            },
        )
        .annotates(),
        tool(
            Group::Core,
            "set_comment",
            "Comment an instruction or address; comments show in the disassembly and are saved beside the binary.",
            |project, arguments: CommentArgs| {
                let text = edit_value(arguments.text, arguments.clear, "text")?;
                project.comment(project.resolve(&arguments.at)?, text.as_deref())
            },
        )
        .annotates(),
        tool(
            Group::Core,
            "annotate_batch",
            "Set many names and comments in one call, as one undo step. Entries are checked first; if any is \
             invalid, nothing applies and each problem is listed by index. Each `at` resolves against the names \
             before the batch.",
            |project, arguments: AnnotateBatchArgs| project.annotate_batch(&arguments.entries),
        )
        .annotates(),
        tool(
            Group::Core,
            "check_names",
            "Pre-flight candidate names: whether each is a valid identifier, address-shaped, or already used (where).",
            |project, arguments: CheckNamesArgs| project.check_names(&arguments.names),
        ),
        tool(Group::Core, "list_annotations", "Every user name and comment, by address.", |project, _: Nothing| {
            Ok(project.annotation_list())
        }),
        tool(
            Group::Core,
            "record_finding",
            "Record what you established, still don't know, or want answered (kind finding, unknown or question), with \
             the tool calls that support it, in a ledger saved beside the binary \
             (list_findings reads it). Without `id` it creates an entry and returns its id; with `id` it updates only \
             the fields given. There is no delete: set status rejected. One undo step per call; at most 1024 entries.",
            |project, arguments: crate::LedgerRequest| project.record_finding(&arguments),
        )
        .annotates(),
        tool(
            Group::Core,
            "list_findings",
            "Page the investigation ledger by kind, status, address, function or text, with open/resolved counts \
             per kind. Entries with an address or function recorded on another build of the binary are flagged \
             image_changed.",
            |project, arguments: crate::LedgerQuery| project.list_findings(&arguments),
        ),
        tool(
            Group::Core,
            "show_address",
            "Move the user's view to an address or name, to point out what you are discussing.",
            |project, arguments: At| {
                Ok(serde_json::json!({ "address": format!("{:#x}", project.resolve(&arguments.at)?) }))
            },
        )
        .interactive(),
        tool(
            Group::Core,
            "undo",
            "Undo the last edit or batch made in this session. Returns its edits; empty if there was none.",
            |project, _: Nothing| project.undo(),
        )
        .annotates(),
        tool(
            Group::Core,
            "discard_undo",
            "Drop the last step from this session's undo history without reverting it, when another client's edit \
             blocks undoing it (and so every earlier step). Its edits stay in effect. Refuses a step undo could still \
             revert unless force is true. Returns the dropped edits.",
            |project, arguments: DiscardUndoArgs| project.discard_undo_step(arguments.force),
        ),
        tool(
            Group::Core,
            "redo",
            "Redo the last edit or batch undone. Returns its edits; empty if there was none.",
            |project, _: Nothing| project.redo(),
        )
        .annotates(),
    ]);
    tools.extend(patch_page::tools());
    tools.extend(integrity_page::tools());
    tools
}

/// The tool running `workflow`, its report shrunk to fit one result.
fn workflow_tool(workflow: &'static dyn Workflow) -> Tool {
    let handler = move |project: &Project, input: Value| -> Result<Value, String> {
        let options = workflow.options(input)?;
        let report = fitted(workflow.run(project, &options)).map_err(|error| error_chain(&error))?;
        serde_json::to_value(report).map_err(|error| error.to_string())
    };
    Tool {
        group: workflow.group(),
        name: workflow.name(),
        description: workflow.description(),
        input_schema: workflow.input_schema(),
        interactive: false,
        effect: Effect::None,
        reads_annotations: true,
        handler: Handler::Borrowed(Box::new(handler)),
    }
}

/// The group of the tool (or file tool) `name` in the registry.
pub fn group_of(name: &str) -> Option<Group> {
    static GROUPS: std::sync::OnceLock<std::collections::HashMap<&'static str, Group>> = std::sync::OnceLock::new();
    let groups = GROUPS.get_or_init(|| {
        let tools = tools().into_iter().map(|tool| (tool.name, tool.group));
        tools.chain(file_tools().into_iter().map(|tool| (tool.name, tool.group))).collect()
    });
    groups.get(name).copied()
}

/// Runs the tool `name` with `input`, returning its result as text for the model and whether it failed.
pub fn call(tools: &[Tool], project: &Project, name: &str, input: Value) -> (String, bool) {
    dispatch(tools, name, input, |tool, input| match &tool.handler {
        Handler::Borrowed(handler) => handler(project, input),
        Handler::Shared(_) => Err(format!("tool {name} requires shared-project dispatch (call_shared)")),
    })
}

/// The whole result of a tool that only reads `project`, for a caller without a limit on a result's length:
/// [`call`] cuts a longer one in the middle.
pub fn call_whole(tools: &[Tool], project: &Project, name: &str, input: Value) -> Result<Value, String> {
    match tools.iter().find(|tool| tool.name == name).map(|tool| &tool.handler) {
        Some(Handler::Borrowed(handler)) => handler(project, input),
        _ => Err(format!("no tool {name} that only reads")),
    }
}

/// Runs against the current immutable effective snapshot and replaces it after annotation edits.
/// A snapshot acquisition failure is an error, never permission to read the old bytes.
pub fn call_shared(tools: &[Tool], project: &mut Arc<Project>, name: &str, input: Value) -> (String, bool) {
    call_shared_inner(tools, project, name, input, false, None, &mut None)
}

/// Like `call_shared`, but refuses to follow a newer snapshot before admitting the handler.
pub fn call_shared_bound(tools: &[Tool], project: &mut Arc<Project>, name: &str, input: Value) -> (String, bool) {
    let expected = project.annotation_revision().ok();
    call_shared_bound_revision(tools, project, name, input, expected.as_ref()).0
}

/// Compares held byte and annotation identities within one original project's snapshot lineage.
pub fn same_effective_revision(left: &Project, right: &Project) -> bool {
    Arc::ptr_eq(&left.patch_revision(), &right.patch_revision())
        && left
            .annotation_revision()
            .ok()
            .zip(right.annotation_revision().ok())
            .is_some_and(|(left, right)| Arc::ptr_eq(&left, &right))
}

/// Includes the exact validated annotation-view identity, not a later read of a live original project's map.
pub fn call_shared_bound_revision(
    tools: &[Tool],
    project: &mut Arc<Project>,
    name: &str,
    input: Value,
    expected_revision: Option<&Arc<()>>,
) -> ((String, bool), Option<Arc<()>>) {
    let mut revision = None;
    let result = call_shared_inner(tools, project, name, input, true, expected_revision, &mut revision);
    (result, revision)
}

fn call_shared_inner(
    tools: &[Tool],
    project: &mut Arc<Project>,
    name: &str,
    input: Value,
    bound: bool,
    expected_revision: Option<&Arc<()>>,
    revision: &mut Option<Arc<()>>,
) -> (String, bool) {
    dispatch(tools, name, input, |tool, input| {
        let current = project.effective_snapshot().map_err(|error| error_chain(&error))?;
        if bound
            && (!same_effective_revision(project, &current)
                || expected_revision.is_some_and(|expected| {
                    !current.annotation_revision().is_ok_and(|now| Arc::ptr_eq(&now, expected))
                }))
        {
            return Err("assistant snapshot changed before tool admission; no tool dispatched".to_owned());
        }
        *project = current;
        match &tool.handler {
            Handler::Shared(handler) => {
                let result = handler(project, input)?;
                if bound && tool.effect == Effect::Annotations {
                    if let (Some(expected), Some(transition)) = (expected_revision, &result.transition)
                        && Arc::ptr_eq(expected, &transition.before)
                        && project.annotation_revision().is_ok_and(|after| Arc::ptr_eq(&after, &transition.after))
                    {
                        *revision = Some(Arc::clone(&transition.after));
                    }
                } else {
                    *revision = project.annotation_revision().ok();
                }
                Ok(result.value)
            }
            Handler::Borrowed(handler) => {
                let before = (bound && tool.effect == Effect::Annotations && tool.name != "batch").then(|| {
                    (
                        serde_json::to_value(project.annotation_list()).expect("annotation JSON"),
                        project.patch_revision(),
                    )
                });
                let result = handler(project, input);
                if tool.effect != Effect::Annotations {
                    if result.is_ok() {
                        *revision = project.annotation_revision().ok();
                    }
                    return result;
                }
                if bound && tool.name == "batch" {
                    return result.map(|receipt| {
                        post_commit_refresh_unavailable(
                            receipt,
                            "batch outcome has no atomic run-attribution witness; \
                             retain the outcome and stop; do not automatically retry",
                        )
                    });
                }
                match project.effective_snapshot() {
                    Ok(current) => {
                        let stamp = match current.annotation_revision() {
                            Ok(stamp) => stamp,
                            Err(error) => {
                                return result
                                    .map(|receipt| post_commit_refresh_unavailable(receipt, &error_chain(&error)));
                            }
                        };
                        if let (Some((before, patches)), Ok(receipt)) = (&before, &result) {
                            let after = serde_json::to_value(current.annotation_list()).expect("annotation JSON");
                            if !Arc::ptr_eq(patches, &current.patch_revision())
                                || !exact_edit_transition(before, receipt, &after)
                                || !current.annotation_revision().is_ok_and(|now| Arc::ptr_eq(&now, &stamp))
                            {
                                return result.map(|receipt| {
                                    post_commit_refresh_unavailable(
                                        receipt,
                                        "annotation transition cannot be attributed exclusively to this run",
                                    )
                                });
                            }
                        }
                        *revision = Some(stamp);
                        *project = current;
                        result
                    }
                    Err(error) => result.map(|receipt| post_commit_refresh_unavailable(receipt, &error_chain(&error))),
                }
            }
        }
    })
}

fn exact_edit_transition(before: &Value, receipt: &Value, after: &Value) -> bool {
    if before == after {
        return true;
    }
    let mut expected = before.clone();
    let edits = receipt.as_array().cloned().unwrap_or_else(|| vec![receipt.clone()]);
    for edit in edits {
        let field = match edit["field"].as_str() {
            Some("name") => "names",
            Some("comment") => "comments",
            Some("signature") => "signatures",
            Some("types") => "types",
            Some("global") => "globals",
            _ => return false,
        };
        let Some(address) = edit.get("address").and_then(Value::as_str) else {
            return false;
        };
        let Some(value) = edit.get("value") else {
            return false;
        };
        let Some(rows) = expected[field].as_array_mut() else {
            return false;
        };
        rows.retain(|row| row["address"] != address);
        if !value.is_null() {
            let Some(text) = value.as_str() else {
                return false;
            };
            rows.push(serde_json::json!({ "address": address, "text": text }));
        }
        rows.sort_by_key(|row| {
            row["address"]
                .as_str()
                .and_then(|text| text.strip_prefix("0x"))
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .unwrap_or(0)
        });
    }
    expected == *after
}

fn post_commit_refresh_unavailable(receipt: Value, error: &str) -> Value {
    let value = serde_json::json!({
        "result": receipt,
        "post_commit_refresh": {
            "status": "unavailable", "handler_succeeded": true,
            "rollback_performed": false,
            "error": pdb_bounded_text(error, 256),
        },
    });
    fit_committed_result(value)
}

fn result_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    rampage_arch::hex::bytes(&Sha256::digest(bytes))
}

fn evidence_value(value: &Value) -> Value {
    let bytes = serde_json::to_vec(value).expect("JSON value serialization");
    if bytes.len() <= 1024 {
        value.clone()
    } else {
        serde_json::json!({
            "omitted": true, "json_bytes": bytes.len(), "sha256": result_digest(&bytes),
        })
    }
}

fn fit_committed_result(value: Value) -> Value {
    let bytes = serde_json::to_vec(&value).expect("JSON value serialization");
    if bytes.len() <= MAX_RESULT_CHARS {
        return value;
    }
    let original = value.get("result").unwrap_or(&value);
    let original_bytes = serde_json::to_vec(original).expect("JSON value serialization");
    let mut evidence = serde_json::Map::new();
    for field in [
        "address",
        "field",
        "changed",
        "value",
        "status",
        "apply_requested",
        "whole_apply_succeeded",
        "applied_total",
        "preserved_total",
        "imported_types_total",
        "receipt",
        "source_sha256",
        "effective_sha256",
        "revision_sha256",
        "active_ranges",
        "changed_bytes",
    ] {
        if let Some(value) = original.get(field) {
            evidence.insert(field.to_owned(), evidence_value(value));
        }
    }
    let entries = original.as_array().map(|items| {
        items
            .iter()
            .take(8)
            .map(|item| {
                let mut fields = serde_json::Map::new();
                for field in ["address", "field", "changed", "value"] {
                    if let Some(value) = item.get(field) {
                        fields.insert(field.to_owned(), evidence_value(value));
                    }
                }
                Value::Object(fields)
            })
            .collect::<Vec<_>>()
    });
    serde_json::json!({
        "handler_succeeded": true, "rollback_performed": false,
        "post_commit_refresh": value.get("post_commit_refresh").map(evidence_value).unwrap_or(Value::Null),
        "post_commit_refresh_status": if value["post_commit_refresh"]["status"] == "unavailable" {
            Value::String("unavailable".to_owned())
        } else { Value::Null },
        "result_representation": "commit_evidence_summary",
        "full_result_omitted": true,
        "full_result_json_bytes": original_bytes.len(),
        "full_result_sha256": result_digest(&original_bytes),
        "commit_evidence": evidence,
        "result_items": original.as_array().map(Vec::len),
        "entry_evidence": entries,
        "entry_evidence_omitted": original.as_array().map(|items| items.len().saturating_sub(8)),
    })
}

pub use arguments::{
    admitted_arguments, check_arguments, check_tool_arguments, normalize_arguments, normalize_tool_arguments,
    with_arguments_note,
};

/// A page of results (`total`, `offset`, `items`) over [`MAX_RESULT_CHARS`], fitted as [`crate::FittedPage`] is: the
/// leading whole items that fit, `byte_capped: true`, and `next_offset` (`null` past the last item). Unlike a
/// `FittedPage`, a page that fits as it is gains neither field. `false` (and `value` unchanged) when it is no such
/// page, or dropping items would not help: not even the first item fits, or all of them do and the rest of the page
/// is what is too large.
fn fit_page(value: &mut Value) -> bool {
    let (Some(offset), Some(total)) =
        (value.get("offset").and_then(Value::as_u64), value.get("total").and_then(Value::as_u64))
    else {
        return false;
    };
    if value.get("next_offset").is_some() {
        return false;
    }
    let Some(mut items) = value.get_mut("items").and_then(Value::as_array_mut).map(std::mem::take) else {
        return false;
    };
    // The page without its items, with the largest paging fields, sets the items' budget.
    value["next_offset"] = serde_json::json!(total);
    value["byte_capped"] = Value::Bool(true);
    let fits = crate::rows::item_budget(&*value)
        .and_then(|budget| crate::rows::fit_window(items.iter(), usize::MAX, budget))
        .ok()
        .filter(|window| window.byte_capped)
        .map(|window| window.items.len());
    let object = value.as_object_mut().expect("a page is an object");
    let Some(fits) = fits else {
        object.remove("next_offset");
        object.remove("byte_capped");
        object.insert("items".to_owned(), Value::Array(items));
        return false;
    };
    items.truncate(fits);
    let next = offset.saturating_add(fits as u64);
    object.insert("next_offset".to_owned(), if next < total { serde_json::json!(next) } else { Value::Null });
    object.insert("items".to_owned(), Value::Array(items));
    true
}

/// A tool's JSON result as the text sent: a page over [`MAX_RESULT_CHARS`] fitted ([`fit_page`]), and anything still
/// over it cut, with [`TRUNCATION_MARKER`] at the end.
pub fn result_text(mut value: Value) -> String {
    let mut text = value.to_string();
    if text.len() > MAX_RESULT_CHARS && fit_page(&mut value) {
        text = value.to_string();
    }
    if text.len() > MAX_RESULT_CHARS {
        let cut = (0..=MAX_RESULT_CHARS).rev().find(|&index| text.is_char_boundary(index)).unwrap_or(0);
        text.truncate(cut);
        text.push_str(TRUNCATION_MARKER);
    }
    text
}

fn dispatch(
    tools: &[Tool],
    name: &str,
    input: Value,
    run: impl FnOnce(&Tool, Value) -> Result<Value, String>,
) -> (String, bool) {
    let Some(tool) = tools.iter().find(|tool| tool.name == name) else {
        return (format!("unknown tool {name}"), true);
    };
    let apply_requested = input
        .get("apply")
        .and_then(Value::as_bool)
        .or_else(|| (input.is_object() && input.get("apply").is_none()).then_some(false));
    if name == "import_debug_layouts"
        && let Err(error) = validate_debug_layout_arguments(&input)
    {
        return (debug_layout_import_error(&error, apply_requested), true);
    }
    match run(tool, input) {
        Ok(value) => {
            let text = if tool.effect == Effect::Annotations {
                fit_committed_result(value).to_string()
            } else if name == "import_debug_layouts" {
                value.to_string()
            } else {
                result_text(value)
            };
            (text, false)
        }
        Err(error) if name == "import_pdb_names" => (pdb_import_error(&error, apply_requested), true),
        Err(error) if name == "import_debug_layouts" => (debug_layout_import_error(&error, apply_requested), true),
        Err(error) => (error, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The declaration block after `{` goes, up to and with its blank line; a body without one is left alone.
    #[test]
    fn declarations_are_dropped_from_the_body_only() {
        let code = "\nint4 sub_1000(int4 param_1)\n\n{\n  int4 iVar1;\n  code *pcVar2;\n  xunknown4 (*paStack_10) [4];\n  \n  iVar1 = sub_2000(param_1);\n  return iVar1;\n}\n";
        let (kept, dropped, removed) = without_declarations(code).unwrap();
        assert_eq!(dropped, 3);
        assert_eq!(&code[removed], "  int4 iVar1;\n  code *pcVar2;\n  xunknown4 (*paStack_10) [4];\n  \n");
        assert_eq!(kept, "\nint4 sub_1000(int4 param_1)\n\n{\n  iVar1 = sub_2000(param_1);\n  return iVar1;\n}\n");
        // No declarations: the first lines are statements.
        assert!(without_declarations("\nvoid f(void)\n\n{\n  sub_2000();\n  \n  return;\n}\n").is_none());
        assert!(without_declarations("\nvoid f(void)\n\n{\n  return;\n}\n").is_none());
    }

    /// The `next` call of a list that left functions over keeps `declarations: false`.
    #[test]
    fn a_list_continuation_keeps_declarations_off() {
        let args: DecompileToolArgs =
            serde_json::from_value(serde_json::json!({"at": ["a", "b"], "declarations": false})).unwrap();
        let result = decompile_list_result(&[], &["b".to_owned()], &[], &args, false);
        assert_eq!(result["next"]["declarations"], Value::Bool(false), "{result}");
        assert_eq!(result["next"]["at"], serde_json::json!(["b"]), "{result}");
        let args: DecompileToolArgs = serde_json::from_value(serde_json::json!({"at": ["a", "b"]})).unwrap();
        assert!(decompile_list_result(&[], &["b".to_owned()], &[], &args, false)["next"].get("declarations").is_none());
    }

    /// A page over the budget (a field run's `list_strings` of long, escape-heavy strings) keeps the items that fit
    /// and stays valid JSON, instead of being cut mid-string; a page whose first item is too large is left to the cut.
    #[test]
    fn an_oversized_page_keeps_whole_items_and_names_the_next_offset() {
        let text = "\\\"\u{1}".repeat(400);
        let items: Vec<Value> = (0..1000).map(|index| serde_json::json!({ "index": index, "text": text })).collect();
        let mut page = serde_json::json!({ "total": 5000, "offset": 2000, "items": items });
        assert!(fit_page(&mut page));
        let kept = page["items"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 1000, "{kept}");
        assert_eq!(page["next_offset"], 2000 + kept);
        assert_eq!(page["byte_capped"], true);
        let encoded = page.to_string();
        assert!(encoded.len() <= MAX_RESULT_CHARS, "{}", encoded.len());
        assert_eq!(serde_json::from_str::<Value>(&encoded).unwrap(), page);

        let mut single = serde_json::json!({ "total": 1, "offset": 0, "items": ["x".repeat(MAX_RESULT_CHARS)] });
        let before = single.clone();
        assert!(!fit_page(&mut single));
        assert_eq!(single, before);
    }

    #[test]
    fn sleigh_input_budget_streams_escaped_bytes_and_stops_before_visiting_later_fields() {
        use serde::ser::SerializeSeq;
        use std::cell::Cell;

        struct CountedInput<'a> {
            escaped: &'a str,
            visits: &'a Cell<usize>,
        }
        impl Serialize for CountedInput<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut sequence = serializer.serialize_seq(Some(2))?;
                self.visits.set(self.visits.get() + 1);
                sequence.serialize_element(self.escaped)?;
                self.visits.set(self.visits.get() + 1);
                sequence.serialize_element("must not be visited after budget refusal")?;
                sequence.end()
            }
        }
        let escaped = "\"".repeat(MAX_SLEIGH_REQUEST_BYTES / 2 + 1);
        let visits = Cell::new(0);
        assert!(check_sleigh_input_budget(&CountedInput { escaped: &escaped, visits: &visits }).is_err());
        assert_eq!(visits.get(), 1);
        assert!(check_sleigh_input_budget(&serde_json::json!({"profile":"6502:LE:16:default"})).is_ok());
    }

    #[test]
    fn code_view_fits_large_details_without_truncating_code_or_hiding_recovery_evidence() {
        use rampage_decompiler::results::{
            FrameBaseConvention, FrameContext, RecoveryDiagnostics, RecoveryStatus, RecoveryWarning, Storage,
            StorageKind, StructuredResult, TypeInfo, Variable, VariableKind, WarningKind,
        };

        let mut structure = StructuredResult::empty();
        structure.variables = [
            ("stack_value", StorageKind::Spacebase, "stack", 4, 0xffff_fffc),
            ("register_value", StorageKind::Processor, "register", 8, 0x10),
        ]
        .into_iter()
        .map(|(name, kind, space, address_size_bytes, address)| Variable {
            name: name.to_owned(),
            data_type: TypeInfo { name: "int4".to_owned(), size: 4 },
            kind: VariableKind::Local,
            storage: vec![Storage {
                kind,
                space: Some(space.to_owned()),
                address_size_bytes: Some(address_size_bytes),
                address: Some(address),
                size: 4,
                use_ranges: Some(Vec::new()),
                dynamic_hash: None,
                symbol_offset: Some(0),
                is_piece: Some(false),
                join_logical_size: None,
                pieces: Vec::new(),
            }],
        })
        .collect();
        structure.diagnostics = Some(RecoveryDiagnostics {
            bad_data: true,
            unimplemented: false,
            unresolved_calls: 1,
            unresolved_indirect_jumps: 0,
            partial_jump_tables: 0,
            warnings: vec![RecoveryWarning {
                kind: WarningKind::Body,
                address: Some(0x1000),
                message: "uncertain boundary".to_owned(),
            }],
        });
        structure.frame_context = Some(FrameContext {
            stack_space: "stack".to_owned(),
            address_size_bytes: 4,
            base_convention: FrameBaseConvention::Unknown,
            base_register: None,
        });
        let variables = crate::variables::descriptors(&structure);
        let mut full = serde_json::to_value(crate::Decompilation {
            address: 0x1000,
            name: "partial_function".to_owned(),
            code: "int partial_function(void) { return 7; }".to_owned(),
            language_id: "AARCH64:LE:64:v8A:default".to_owned(),
            tokens: vec![crate::decompile::DecompiledToken {
                text: "x".repeat(MAX_RESULT_CHARS),
                kind: "comment".to_owned(),
                address: Some(0x1000),
                span: None,
            }],
            structure,
            recovery_status: RecoveryStatus::Incomplete,
            variables,
        })
        .unwrap();
        full["context"] = serde_json::json!({
            "scope":"exact_entry", "validation":"analyst_asserted", "full_image_mapping":true,
            "omissions":["bounded local context"],
        });
        let error = decompilation_view(full.clone(), DecompileView::Full).unwrap_err();
        assert!(error.to_string().contains("view=code"));
        let compact = decompilation_view(full.clone(), DecompileView::Code).unwrap();
        for field in ["address", "name", "code", "language_id", "context", "recovery_status", "variables"] {
            assert_eq!(compact[field], full[field], "code view changed {field}");
        }
        assert_eq!(compact["diagnostics"], full["structure"]["diagnostics"]);
        assert_eq!(compact["structure_metadata"]["frame_context"], full["structure"]["frame_context"]);
        assert_eq!(compact["structure_metadata"]["variables"], full["structure"]["variables"]);
        assert_eq!(compact["structure_metadata"]["variables"][0]["storage"][0]["address_size_bytes"], 4);
        assert_eq!(compact["structure_metadata"]["variables"][1]["storage"][0]["address_size_bytes"], 8);
        assert!(compact.to_string().len() <= MAX_RESULT_CHARS);
        for field in ["code", "structure", "context"] {
            let mut oversized = full.clone();
            match field {
                "code" => {
                    oversized["code"] =
                        serde_json::json!(format!("/*{}*/\nint f(void) {{ return 7; }}", "x".repeat(MAX_RESULT_CHARS)))
                }
                "structure" => {
                    oversized["structure"]["diagnostics"]["warnings"][0]["message"] =
                        Value::String("\"".repeat(MAX_RESULT_CHARS))
                }
                "context" => oversized["context"]["omissions"] = serde_json::json!(["\"".repeat(MAX_RESULT_CHARS)]),
                _ => unreachable!(),
            }
            let error = decompilation_view(oversized, DecompileView::Code).unwrap_err();
            assert!(error.to_string().contains("byte budget"), "{field}: {error}");
            assert!(!error.to_string().contains("native shape"), "{field}: {error}");
        }
    }

    #[test]
    fn every_tool_name_belongs_to_exactly_one_listed_group() {
        let mut groups: std::collections::BTreeMap<&str, Vec<Group>> = std::collections::BTreeMap::new();
        for (name, group) in tools()
            .iter()
            .map(|tool| (tool.name, tool.group))
            .chain(file_tools().iter().map(|tool| (tool.name, tool.group)))
        {
            groups.entry(name).or_default().push(group);
        }
        for (name, in_groups) in &groups {
            assert_eq!(in_groups.len(), 1, "{name} is registered in {in_groups:?}");
            assert!(Group::ALL.contains(&in_groups[0]), "{name}");
        }
        for group in Group::ALL {
            assert!(groups.values().any(|in_groups| in_groups[0] == group), "{group:?} has no tools");
            assert_eq!(group.name().parse::<Group>(), Ok(group));
        }
        assert!("everything".parse::<Group>().unwrap_err().contains("core, detection"));
        assert_eq!(group_of("list_packs"), Some(Group::Detection));
        let listing = file_tools().into_iter().find(|tool| tool.name == "list_packs").unwrap();
        let packs = listing.call(&Packs::default(), serde_json::json!({})).unwrap();
        assert_eq!(packs[0]["name"], crate::packs::BUILTIN_PACK);
    }

    #[test]
    fn binary_info_keeps_its_schema_validation_and_json_result() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let tools = tools();
        let (text, failed) = call(&tools, &project, "binary_info", serde_json::json!({}));
        assert!(!failed);
        let result: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(result, serde_json::to_value(project.summary()).unwrap());
        let (text, failed) = call(&tools, &project, "binary_info", serde_json::json!(42));
        assert!(failed);
        assert!(text.starts_with("invalid arguments:"));
    }

    #[test]
    fn pdb_pages_keep_whole_import_receipts_and_exact_totals_under_the_byte_cap() {
        use rampage_loaders::pdb::{PdbFunction, PdbIdentity, PdbReport};

        let imported = || crate::PdbImport {
            preview: PdbReport {
                identity: Some(PdbIdentity { guid: [0xab; 16], age: 42 }),
                functions: (0..5000)
                    .map(|index| PdbFunction {
                        address: 0x140001000 + index * 16,
                        name: format!("symbol_{index}_{}", "x".repeat(700)),
                    })
                    .collect(),
                warnings: vec!["\u{03bb}\n".repeat(10_000)],
            },
            applied: (3..5000).map(|index| 0x140001000 + index * 16).collect(),
            preserved: (0..3).map(|index| 0x140001000 + index * 16).collect(),
        };
        assert!(serde_json::to_string(&imported()).unwrap().len() > MAX_RESULT_CHARS);
        let capacity = pdb_detail_capacity().unwrap();
        let first = pdb_import_page(imported(), true, 0, 1000, capacity);
        let text = first.to_string();
        assert!(text.len() <= MAX_RESULT_CHARS, "{}", text.len());
        let first: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(first["whole_apply_succeeded"], true);
        assert_eq!(first["status"], "applied");
        assert_eq!(first["preview_total"], 5000);
        assert_eq!(first["applied_total"], 4997);
        assert_eq!(first["preserved_total"], 3);
        assert_eq!(first["warnings_total"], 1);
        assert_eq!(first["details_total"], 5001);
        assert_eq!(first["byte_capped"], true);
        assert_eq!(first["more"], true);
        assert_eq!(first["details"][0]["status"], "preserved");
        assert_eq!(first["details"][3]["status"], "applied");
        let next = first["next_offset"].as_u64().unwrap() as usize;
        assert!(next > 0 && next < 1000);
        assert_eq!(next, first["details"].as_array().unwrap().len());
        let second = pdb_import_page(imported(), true, next, 1000, capacity);
        assert!(second.to_string().len() <= MAX_RESULT_CHARS);
        assert_eq!(second["identity"], first["identity"]);
        assert_eq!(second["applied_total"], first["applied_total"]);
        assert_eq!(second["details"][0]["address"], format!("{:#x}", 0x140001000u64 + next as u64 * 16));

        let last = pdb_import_page(imported(), true, 5000, 1000, capacity);
        let last: Value = serde_json::from_str(&last.to_string()).unwrap();
        assert!(last.to_string().len() <= MAX_RESULT_CHARS);
        assert_eq!(last["whole_apply_succeeded"], true);
        assert_eq!(last["applied_total"], 4997);
        assert_eq!(last["more"], false);
        assert_eq!(last["next_offset"], Value::Null);
        assert_eq!(last["details"][0]["kind"], "warning");
        assert_eq!(last["details"][0]["text_truncated"], true);
        assert_eq!(last["details"][0]["text_bytes"], 30_000);

        let mut preview = imported();
        preview.applied.clear();
        let preview = pdb_import_page(preview, false, usize::MAX, 1, capacity);
        assert_eq!(preview["status"], "preview");
        assert_eq!(preview["whole_apply_succeeded"], false);
        assert_eq!(preview["preview_total"], 5000);
        assert_eq!(preview["applied_total"], 0);
        assert_eq!(preview["offset"], 5001);
        assert_eq!(preview["details"], serde_json::json!([]));
        assert_eq!(preview["more"], false);
    }

    #[test]
    fn pdb_error_receipts_bound_escaped_unicode_without_losing_failure_status() {
        let message = "\0\n\u{03bb}".repeat(30_000);
        let text = pdb_import_error(&message, Some(true));
        assert!(text.len() <= MAX_RESULT_CHARS);
        let receipt: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(receipt["ok"], false);
        assert_eq!(receipt["apply_requested"], true);
        assert_eq!(receipt["whole_apply_succeeded"], false);
        assert_eq!(receipt["applied_total"], 0);
        assert_eq!(receipt["error_truncated"], true);
        assert!(message.starts_with(receipt["error"].as_str().unwrap()));
    }

    #[test]
    fn pdb_byte_capped_pages_always_advance_even_for_maximally_escaped_detail_text() {
        use rampage_loaders::pdb::{PdbFunction, PdbIdentity, PdbReport};

        let imported = || crate::PdbImport {
            preview: PdbReport {
                identity: Some(PdbIdentity { guid: [0xff; 16], age: u32::MAX }),
                functions: (0..3)
                    .map(|index| PdbFunction { address: u64::MAX - index, name: "\0".repeat(MAX_PDB_DETAIL_BYTES) })
                    .collect(),
                warnings: vec!["\0".repeat(MAX_PDB_DETAIL_BYTES * 2)],
            },
            applied: vec![u64::MAX],
            preserved: vec![u64::MAX - 1, u64::MAX - 2],
        };
        let capacity = pdb_detail_capacity().unwrap();
        let mut offset = 0;
        let mut pages = 0;
        loop {
            let page = pdb_import_page(imported(), true, offset, 1000, capacity);
            let text = page.to_string();
            assert!(text.len() <= MAX_RESULT_CHARS, "{}", text.len());
            let page: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(page["whole_apply_succeeded"], true);
            assert_eq!(page["applied_total"], 1);
            assert_eq!(page["preserved_total"], 2);
            let count = page["details"].as_array().unwrap().len();
            assert!(count > 0);
            pages += 1;
            assert!(pages <= 4);
            if page["more"] == false {
                assert_eq!(offset + count, 4);
                assert_eq!(page["next_offset"], Value::Null);
                assert_eq!(page["details"].as_array().unwrap().last().unwrap()["text_truncated"], true);
                break;
            }
            assert_eq!(page["byte_capped"], true);
            let next = page["next_offset"].as_u64().unwrap() as usize;
            assert_eq!(next, offset + count);
            offset = next;
        }
        assert!(pages > 1);
    }
}
