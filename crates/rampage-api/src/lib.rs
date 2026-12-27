//! The single command and query surface shared by the CLI, the MCP server and the UI.

mod analysis_cache;
mod android;
mod android_code;
mod android_privacy;
pub mod annotations;
mod archive;
mod assembly;
mod batch;
mod benchmark;
mod branch_observation;
mod build_info;
pub mod build_match;
mod call_abi;
mod call_arguments;
mod capabilities;
mod carve;
pub mod claims;
mod class_recovery;
mod class_roles;
mod compression_probe;
mod constant_data;
mod container_record;
mod correlation;
mod cpp_exceptions;
mod data;
mod data_pointers;
mod debug_control;
mod debug_correlation;
mod debug_import;
mod debug_layout_import;
pub(crate) mod debug_type_import;
mod debug_writes;
mod debugger;
mod debugger_capture;
mod decode_codecs;
mod decode_content;
mod decode_gzip;
mod decode_lzma;
mod decode_sysex;
mod decoder;
mod decompile;
mod decompile_cache;
mod imx_boot;
mod zimage;
pub use decompile_cache::DECOMPILE_CACHE_VERSION;
pub mod derived_cache;
mod detect;
mod diagnostics;
mod dotnet;
pub mod endpoints;
mod member_path;
mod uboot_env;
mod unreachable_blocks;
mod virtual_calls;
pub use member_path::{
    EmbeddedAt, MEMBER_SEPARATOR, MemberPath, embedded_filesystem, member_directory, member_offset, parse_member,
    stage_member,
};
pub use virtual_calls::ClassScope;
pub mod evaluate;
mod fid_signatures;
mod file_contents;
pub mod file_layout;
mod file_strings;
mod files;
mod findings;
mod firmware_diff;
pub mod flywheel;
mod frame;
mod fs_image;
mod fuzzy_signatures;
mod go_strings;
mod graph;
mod headerless_triage;
mod image_export;
mod import_absence;
mod import_types;
mod init_services;
mod inline_strings;
pub mod integrity;
mod jumptable;
mod language_page;
pub mod layout_containers;
pub mod layout_formats;
mod list_dir;
mod listing;
mod locks;
mod module_references;
mod objc;
mod offset;
mod operand_types;
mod output_file;
pub use output_file::ends_in_separator;
pub mod pack_archive;
pub mod packs;
mod patches;
mod pe_inspect;
mod peripheral_map;
mod peripherals;
mod plugin_triage;
mod pointer_compare;
mod pointer_observation;
mod pointer_view;
mod privacy_tree;
mod project;
mod project_workspace;
mod propagation;
mod pyinstaller;
mod range_source;
mod raw_code;
mod raw_file;
mod raw_project;
mod rows;
mod runtime_compare;
pub mod search;
pub mod search_code;
mod search_request;
mod session;
mod signature_import;
mod signatures;
pub mod sleigh_window;
mod summary;
mod svd;
pub mod tool_views;
pub mod tools;
mod transfer;
mod type_headers;
mod type_library;
mod typed_data;
mod variables;
mod vector_report;
mod wasm;
pub mod workflows;
mod xrefs;

use std::path::PathBuf;

use rampage_arch::UnsupportedArch;
use rampage_loaders::LoadError;

pub use analysis_cache::{
    ANALYSIS_CACHE_MAX_VARIABLE, ANALYSIS_CACHE_VARIABLE, ANALYSIS_VERSION, AnalysisStore, AnalysisStoreStatus,
    DEFAULT_MAX_BYTES, DerivedCounts, KindReport, StoreReport, program_digest,
};
pub use android::{DexMetadataQuery, MAX_DEX_PAGE, dex_metadata};
pub use android_code::{DexCodeQuery, MAX_CODE_PAGE, dex_code};
pub use android_privacy::privacy_surface_input;
pub use annotations::{DataTypeAnnotation, DerivedTypeHint, TypeHintAnnotation, TypeHintEvidence, TypeHintTarget};
pub use archive::{
    ArchiveMember, ArchiveMemberRef, ArchivePage, ArchiveQuery, ArchiveRef, MAX_ARCHIVE_PAGE, MAX_ARCHIVE_RESULT_BYTES,
    MAX_MEMBER_SYMBOLS, StaticArchivePage, StaticMemberRow, archive_inventory, is_static_archive,
    static_archive_inventory,
};
pub use assembly::{AssemblyReport, AssemblyRequest};
pub use batch::{
    AnnotationBatchEntry, AnnotationBatchOutcome, AnnotationBatchResult, BatchEntry, BatchOutcome, BatchResult,
    MAX_BATCH, NameCheck,
};
pub use benchmark::{Comparison, ReferenceAnalysis};
pub use branch_observation::{BranchObservation, BranchSlotStatus};
pub use build_info::{BuildInfo, BuildInfoQuery, GoBuildInfo, PclntabCheck, RustAudit};
pub use call_arguments::CallArgument;
pub use carve::{CarvingPage, CarvingReport, MAX_CARVE_PAGE, carve, carve_page, carve_report, container_records};
pub use class_recovery::{ClassRecoveryReport, RecoveredClass};
pub use compression_probe::{
    DecodeArguments, OPEN_AS_RAW_NEXT, ProbeCompressionReport, ProbeCompressionRequest, open_as_raw, probe_compression,
};
pub use correlation::RuntimeCorrelation;
pub use data::{
    DataImport, DataInspection, DataQuery, DataSpan, DataStatus, DataTarget, DataWord, MAX_DATA_BYTES,
    MAX_DATA_RESULT_BYTES, inspect_native_data, resolve_data_address,
};
pub use data_pointers::{DataReference, DataReferences, PointerEvidence};
pub use debug_control::{
    DEFAULT_RUN_WAIT_MS, DebugBreakKind, DebugBreakpoint, DebugBreakpoints, DebugBytes, DebugConnection,
    DebugDisconnected, DebugDump, DebugKill, DebugMemory, DebugModules, DebugRange, DebugRegisters, DebugRegistry,
    DebugRun, DebugSnapshot, DebugStatus, DebugSteps, MAX_DEBUG_SESSIONS, MAX_RUN_WAIT_MS, tool_read_limit,
};
pub use debug_correlation::{
    AnnotatedRegister, BindEvidence, BindingView, BreakTarget, BreakpointLocated, DebugBinding, DebugEvidence,
    DebugLocation, DebugStepped, EvidenceMemory, EvidenceRange, EvidenceRegister, Located, MAX_BINDINGS, OverStep,
    Pointee, STEP_OUT_RULE, ShowAddress, SlideCheck, StopLocations,
};
pub use debug_import::DebugImport;
pub use debug_layout_import::{
    DebugLayoutFunction, DebugLayoutImport, DebugLayoutPreview, DebugLayoutProjection, DebugLayoutReport,
    DebugLayoutReview, DebugLayoutType, DebugLayoutVirtualEvidence, DebugLayoutVirtualMethodEvidence,
    DebugLayoutVtableEvidence,
};
pub use debug_type_import::{
    DebugTypesDetail, DebugTypesImport, DebugTypesManifest, DebugTypesRequest, DebugTypesSignature,
};
pub use debug_writes::{DebugMemoryWrite, DebugRegisterValue, DebugRegisterWrite};
pub use debugger::{
    DebuggerAddress, DebuggerBackend, DebuggerError, DebuggerObservation, DebuggerPermissions, DebuggerRequest,
    DebuggerResponse, DebuggerToken, MAX_DEBUGGER_REQUEST_BYTES, MAX_DEBUGGER_RESPONSE_BYTES, query_debugger,
};
pub use debugger_capture::{
    DebuggerCapturePreview, DebuggerCapturePublication, DebuggerCapturePublicationStatus, DebuggerCaptureRequest,
    DebuggerCaptureStagingRetention, DebuggerCaptureSummary, prepare_debugger_capture,
    read_debugger_capture_publication,
};
pub use decode_content::{
    ContentCodec, DecodeFileRequest, DecodePreview, DecodeReceipt, DecodedContent, LzssFlagOrder, LzssOffsetMode,
    LzssParameters, LzssReferenceLayout, MAX_DECODE_INPUT_BYTES, MAX_DECODE_OUTPUT_BYTES, MAX_DECODE_PREVIEW_BYTES,
    SysexParameters, SysexUnpack, WrittenDecode, decode_file_range, default_initial_write_offset, write_decoded_range,
};
pub use decoder::DecoderInitializationError;
pub use decompile::{
    Decompilation, DecompileEntryOrigin, DecompileEntryRequest, DecompilerConfigurationRevision, EntryContextCounts,
    EntryDecompilation, EntryDecompilationContext, EntryPreparationPhase, EntryPreparationProgress,
    EntryPreparationTimings, EntryValidation,
};
pub use detect::ToolDetections;
pub use dotnet::{DotNetCounts, DotNetIl, DotNetIlQuery, DotNetList, DotNetQuery, DotNetSummary, parse_il_offset};
pub use endpoints::{BlocklistQuery, InventoryQuery, endpoint_blocklist, endpoint_inventory};
pub use fid_signatures::{
    FidHostAdapter, FidReader, FidSignatureReport, FidSignatureRow, FidSignatureStatus, MAX_FID_QUERY_ROWS,
    MAX_FID_REPORT_BYTES,
};
pub use file_contents::{
    FirmwareOpening, FsChild, FsEntry, FsEntryKind, FsLayer, FsTree, android_summary, firmware_openings,
};
pub use file_layout::{FileLayoutReport, FileLayoutRequest, MAX_LAYOUT_BYTES, file_layout};
pub use file_strings::{MAX_FILE_STRINGS_BYTES, file_strings, reads_file_bytes};
pub use files::{
    MAX_CONSTANTS_BYTES, MAX_PACK_MANIFEST_BYTES, MAX_PEID_BYTES, MAX_RULE_FILE_BYTES, MAX_SIGNATURE_DB_BYTES,
    read_bounded,
};
pub use findings::{
    LedgerConfidence, LedgerCounts, LedgerEntry, LedgerEvidence, LedgerKind, LedgerList, LedgerQuery, LedgerRecord,
    LedgerRequest, LedgerStatus, MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, MAX_LEDGER_EVIDENCE, MAX_LEDGER_PAGE,
    MAX_LEDGER_RESOLUTION, MAX_LEDGER_TEXT,
};
pub use firmware_diff::{FirmwareDiffQuery, SideInput, diff_firmware};
pub use frame::{
    FrameCategory, FrameCoordinate, FrameLocation, FrameQuery, FrameRow, FrameSource, FrameTrackerSlot,
    FunctionFrameReport, MAX_FRAME_PAGE, MAX_FRAME_WORK, NativeFrameEvidence, TrackerFrameEvidence,
};
pub use fs_image::{
    FsExtractQuery, FsListQuery, FsReadQuery, MAX_FS_PAGE, filesystem_guidance, fs_extract, fs_list, fs_read,
};
pub use fuzzy_signatures::{
    FuzzyBuildReport, FuzzyBuildRequest, FuzzyExactEvidence, FuzzyFeatureRejection, FuzzySuggestRequest,
    FuzzySuggestion, FuzzySuggestionStatus, FuzzySuggestions, FuzzyTarget, MAX_FUZZY_BUILD_FUNCTIONS,
    MAX_FUZZY_QUERY_FUNCTIONS, fuzzy_code_identity, fuzzy_code_projection,
};
pub use graph::{Edge, EdgeKind, FunctionGraph, GraphBlock, ImportSummary, ReachOptions, ReachVirtual};
pub use headerless_triage::headerless_triage;
pub use image_export::{ExportFormat, ExportImageRequest, ImageExport};
pub use import_types::{ImportPrototype, PosixContext, import_prototype};
pub use integrity::{IntegrityOutcome, IntegrityReport, IntegrityRequest};
pub use jumptable::{JumpTable, JumpTableEntry};
pub use list_dir::{DirEntry, DirListing, ListDirQuery, MAX_DIR_ENTRIES, MAX_LIST_DIR_PAGE, list_dir};
pub use listing::{DisassemblyLine, FunctionListing};
pub use locks::{LockQuery, LockReport, Mechanism as LockMechanism};
pub use module_references::{
    MAX_MODULE_REFERENCE_MODULES, MAX_MODULE_REFERENCE_PAGE, MAX_MODULE_REFERENCE_RESULT_BYTES,
    ModuleReferenceCandidate, ModuleReferenceCoverage, ModuleReferenceInput, ModuleReferenceMetadataOrigin,
    ModuleReferenceMetadataStatus, ModuleReferenceName, ModuleReferenceQuery, ModuleReferenceReport,
    ModuleReferenceRow, ModuleReferenceStatus, ModuleReferenceView, module_references, prepare_module_reference_view,
    validate_module_reference_inputs,
};
pub use objc::{ObjcSendRow, ObjcSendSummary, ObjcSends, ObjcTarget};
pub use offset::{FileOffset, parse_file_offset};
pub use operand_types::{ApplyOperandTypeRequest, OperandAnnotationDisplay, OperandTypeEdit};
pub use packs::{ContentInfo, ContentStatus, PackInfo, PackManifest, Packs};
pub use patches::{
    BytePatch, MAX_ACTIVE_PATCHES, MAX_PATCH_BYTES, MAX_PATCH_SOURCE_BYTES, MAX_TOTAL_PATCH_BYTES, PatchExport,
    PatchOutcome, PatchReceipt,
};
pub use pe_inspect::{
    MAX_RESOURCE_DECODE_BYTES, PeResourcesQuery, PeResourcesSummary, ResourceEntry, ResourceTypeCount,
};
pub use peripheral_map::{
    PeripheralBlockRow, PeripheralCallRow, PeripheralFromRow, PeripheralFunctionBlock, PeripheralFunctionRow,
    PeripheralMapCounts, PeripheralMapQuery, PeripheralMapReport, PeripheralRegisterUse,
};
pub use peripherals::{
    ImportSvdReport, ImportSvdRequest, PeripheralAccess, PeripheralAccessQuery, PeripheralRow, RegisterRow,
};
pub use plugin_triage::{
    MAX_PLUGIN_TRIAGE_REPORT_BYTES, MAX_PLUGIN_TRIAGE_SOURCE_BYTES, PluginTriageProvenance, PluginTriageReport,
    PreparedPluginTriage, open_plugin_triage_source, prepare_plugin_triage, prepare_plugin_triage_with_analysis,
    read_plugin_triage_component,
};
pub use pointer_compare::{PointerChange, PointerComparison};
pub use pointer_observation::{PointerAssessment, PointerObservation};
pub use project::{AnalysisCacheStatus, GoLiteral, PdbImport, PdbPreview, Project, StringRow};
pub use project_workspace::{
    LoadedProjectModule, LoadedProjectWorkspace, ProjectWorkspaceCaptureIdentity, ProjectWorkspaceIdentity,
    ProjectWorkspaceImage, ProjectWorkspaceManifest, ProjectWorkspaceModule, ProjectWorkspaceModuleInput,
    ProjectWorkspaceNavigation, ProjectWorkspaceOptions, ProjectWorkspacePhase, ProjectWorkspacePlatform,
    ProjectWorkspacePreview, ProjectWorkspaceProgress, ProjectWorkspacePublication, ProjectWorkspaceTaskControl,
    QualifiedProjectAddress, capture_project_workspace, capture_project_workspace_controlled,
    capture_project_workspace_with_session, preview_project_workspace, preview_project_workspace_controlled,
    publish_project_workspace, publish_project_workspace_controlled,
};
pub use propagation::{
    MAX_PROPAGATION_CANDIDATES, MAX_PROPAGATION_EDGES, MAX_PROPAGATION_FUNCTIONS, PropagationCandidate,
    PropagationConflict, PropagationCounts, PropagationHintEdit, PropagationRequest, PropagationResult,
    PropagationSkip,
};
pub use pyinstaller::{MAX_PYINSTALLER_PAGE, PyInstallerMiss, PyInstallerPage, PyInstallerResult, pyinstaller_archive};
pub use rampage_analysis::triage::Triage;
pub use rampage_capabilities::Capability;
/// The flag that cancels a debug tool's wait or long read; see [`tools::DebugTool::call_cancellable`].
pub use rampage_debug::Cancel as DebugCancel;
pub use rampage_debug::Consent as DebugConsent;
pub use rampage_decompiler::VariableStorage;
pub use rampage_decompiler::results::RecoveryStatus;
pub use rampage_decompiler::worker::SupervisedMetrics;
pub use rampage_decompiler::worker::WorkerConfig as DecompilerWorkerConfig;
pub use rampage_decompiler::{
    DecompilerOptions, NamedEnumValue, NamedFunctionType, NamedType, NamedTypeField, NamedTypeKind, NamedTypeParameter,
    Platform as DecompilerPlatform,
};
pub use rampage_detect::{Confidence as DetectionConfidence, Detection, Kind as DetectionKind};
pub use rampage_plugin::PluginConfig as ComponentPluginConfig;
pub use rampage_signatures::SignatureDb;
pub use rampage_yara::{MatchedString, YaraMatch};
pub use raw_code::{
    MAX_RAW_CODE_BYTES, MAX_RAW_CODE_INSTRUCTIONS, MAX_RAW_CODE_RESULT_BYTES, RawCodeMode, RawCodeReport,
    RawCodeRequest, RawCodeRow, RawCodeStopReason, inspect_raw_code,
};
pub use raw_file::{RawByteOrder, RawContinuation, RawFileReport, RawFileRequest, inspect_raw_file};
pub use raw_project::{
    RawProjectRequest, container_file_selector, dfuse_file_selector, headerless_format_known, headerless_guidance,
    headerless_guidance_for, imx_file_selector, open_raw_binary, raw_profile_names, record_file_request,
    record_file_selector, resolve_raw_profile, sniff_record_format,
};
pub use rows::{
    Annotation, AnnotationList, EditResult, FittedPage, Fragments, FunctionRow, FunctionsQuery, ImportRow, ListQuery,
    Page, StringsQuery, Summary, label,
};
pub use runtime_compare::{ByteComparison, ComparedSpan, RuntimeComparison, RuntimeRange};
pub use search_request::{
    MAX_SEARCH_REQUEST_BYTES, SearchAddress, SearchRequest, SearchRequestMode, SearchRequestRange,
    SearchRequestReference,
};
pub use session::{MAX_RAW_PROJECT_BYTES, MAX_RAW_PROJECTS, Session, find_decompiler_worker};
pub use signature_import::load_signature_database;
pub use signatures::{
    CALL_GRAPH, EMBEDDED_OPERAND_SIGNATURES, EMBEDDED_SIGNATURES, LibrarySignatureReport, LibrarySignatures,
    MAX_LIBRARY_MEMBERS, SignatureApplication, SignatureMatch, USER_SIGNATURES, build_library_signatures,
    call_graph_names, call_sequences,
};
pub use summary::{BriefPage, FunctionSummary};
pub use tool_views::{
    DECOMPILE_CODE_PAGE_BYTES, SummaryPages, ToolView, ToolViewKind, project_decompilation, project_function_graph,
    project_function_summary, project_tool_view,
};
pub use transfer::{
    DEFAULT_MIN_CONFIDENCE, MatchSummary, TransferApplied, TransferCounts, TransferList, TransferReport,
    TransferRequest, TransferStatus,
};
pub use type_headers::{HeaderBundle, HeaderDeclaration, HeaderProvenance, PreparedHeader};
pub use type_library::{DeclareTypesRequest, TypeLibraryEdit, TypeLibraryEntry, TypeLibraryPage};
pub use typed_data::{
    ApplyDataTypeRequest, DataStringEncoding, DataTypeEdit, MAX_TYPED_DATA_RESULT_BYTES, TypedDataField,
    TypedDataObject, TypedDataQuery, TypedDataReport,
};
pub use variables::{VariableDescriptor, VariableEditRequest, VariableEditResult};
pub use vector_report::{HandlerGroup, VectorRow, VectorTableReport};
pub use wasm::{MAX_WASM_PAGE, WasmList, WasmModulePage, wasm_module};
pub use workflows::{
    Confidence as FindingConfidence, Excerpt, Finding, NextStep, ReportInput, ReportLimits, ReportTarget, Section,
    WorkflowReport,
};
pub use xrefs::{BaseEvidence, ObjcEdge, XrefQuery, XrefRow};

/// How many instructions a disassembly shows unless asked for another count.
pub const DEFAULT_INSTRUCTIONS: usize = 40;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{path}")]
    Load { path: PathBuf, source: LoadError },
    #[error(transparent)]
    Unsupported(#[from] UnsupportedArch),
    #[error("instruction decoder: {0}")]
    DecoderInitialization(#[source] std::sync::Arc<rampage_decompiler::Error>),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    /// A capability that needs an external resource (such as the decompiler's Ghidra specifications) is not
    /// available in this environment.
    #[error("{0}")]
    Unavailable(String),
    /// A recognized native weak-hint context refusal, not a worker transport or hard-annotation error.
    #[error("decompiler: {0}")]
    NativeTypeHintUnsupported(String),
    #[error(transparent)]
    DebuggerCaptureStagingRetained(#[from] DebuggerCaptureStagingRetention),
}
