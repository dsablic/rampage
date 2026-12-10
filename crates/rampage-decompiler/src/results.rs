use serde::{Deserialize, Serialize};

const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;

/// Facts recovered by the decompiler engine, not inferred from rendered C text.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StructuredResult {
    pub provenance: ResultProvenance,
    pub signature: Signature,
    pub variables: Vec<Variable>,
    pub blocks: Vec<BasicBlock>,
    pub calls: Vec<Call>,
    pub jump_tables: Vec<JumpTable>,
    /// None means the producer did not export recovery diagnostics, not that recovery was issue-free.
    #[serde(default)]
    pub diagnostics: Option<RecoveryDiagnostics>,
    /// Native stack-space configuration, not a recovered frame layout or entry-SP equivalence proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_context: Option<FrameContext>,
}

impl StructuredResult {
    pub fn empty() -> Self {
        Self {
            provenance: ResultProvenance::EngineRecovered,
            signature: Signature {
                return_type: TypeInfo { name: "void".to_owned(), size: 0 },
                calling_convention: None,
                variadic: false,
                parameters: Vec::new(),
            },
            variables: Vec::new(),
            blocks: Vec::new(),
            calls: Vec::new(),
            jump_tables: Vec::new(),
            diagnostics: None,
            frame_context: None,
        }
    }
}

/// Bounded to one native stack space and, when configured unambiguously, one base register.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct FrameContext {
    pub stack_space: String,
    /// Ghidra AddrSpace::getAddrSize(), in bytes; not the target's assumed pointer width.
    pub address_size_bytes: u32,
    pub base_convention: FrameBaseConvention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_register: Option<FrameBaseRegister>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameBaseConvention {
    /// The space is indexed relative to its configured Ghidra spacebase register.
    /// This does not establish equivalence to the machine stack pointer at function entry.
    NativeSpacebaseRegister,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct FrameBaseRegister {
    pub space: String,
    #[serde(with = "crate::variables::hex_address")]
    pub address: u64,
    pub size: u32,
    /// Width of the register address space, not the register value's size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_size_bytes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RecoveryDiagnostics {
    pub bad_data: bool,
    pub unimplemented: bool,
    pub unresolved_calls: usize,
    pub unresolved_indirect_jumps: usize,
    pub partial_jump_tables: usize,
    pub warnings: Vec<RecoveryWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RecoveryWarning {
    pub kind: WarningKind,
    pub address: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningKind {
    Header,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStatus {
    Incomplete,
    Warnings,
    NoReportedIssues,
    Unavailable,
}

impl RecoveryStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete recovery",
            Self::Warnings => "recovery warnings",
            Self::NoReportedIssues => "no reported recovery issues (not a correctness guarantee)",
            Self::Unavailable => "recovery diagnostics unavailable",
        }
    }
}

impl StructuredResult {
    pub fn recovery_status(&self) -> RecoveryStatus {
        let Some(diagnostics) = &self.diagnostics else { return RecoveryStatus::Unavailable };
        if diagnostics.bad_data || diagnostics.unimplemented {
            RecoveryStatus::Incomplete
        } else if !diagnostics.warnings.is_empty()
            || diagnostics.unresolved_calls != 0
            || diagnostics.unresolved_indirect_jumps != 0
            || diagnostics.partial_jump_tables != 0
        {
            RecoveryStatus::Warnings
        } else {
            RecoveryStatus::NoReportedIssues
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultProvenance {
    EngineRecovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Signature {
    pub return_type: TypeInfo,
    /// Engine prototype-model name; not necessarily a source compiler ABI designation.
    pub calling_convention: Option<String>,
    pub variadic: bool,
    pub parameters: Vec<Parameter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TypeInfo {
    pub name: String,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Parameter {
    pub name: String,
    pub data_type: TypeInfo,
    pub storage: Storage,
    /// A pointer whose first word this function reads and calls a slot through: a C++ object's vtable pointer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vtable: bool,
    /// Constant addresses this function stores in the pointee's first word: a constructor's or destructor's
    /// vtable pointer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first_word: Vec<u64>,
    /// For a pointer to a structure, the structure's size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointee_size: Option<u32>,
    /// For a pointer to a structure, the structure's fields: what this function's view of the pointee holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointee_fields: Vec<PointeeField>,
}

/// One field of a parameter's pointee structure: where it is, its declared type (a pointer, a vtable pointer, a
/// pointer to a named structure), and how the function uses the value it reads there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct PointeeField {
    pub offset: u32,
    pub size: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pointer: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vtable: bool,
    /// A floating-point value (`float` or `double`, by its size): this function reads or writes it as one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "float")]
    pub floating: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub points_to: Option<String>,
    /// Evidence from this function's code; absent when the value read is used for none of these.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "use")]
    pub usage: Option<FieldUse>,
}

impl PointeeField {
    /// A field with no type beyond its bytes.
    pub fn plain(offset: u32, size: u32) -> Self {
        Self { offset, size, ..Self::default() }
    }
}

/// How a function uses the pointer-sized value it reads from a field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct FieldUse {
    /// Dereferenced or called.
    pub pointer: bool,
    /// A value read through it is called: a vtable pointer.
    pub vtable: bool,
    /// Direct callees' parameters it is passed to unchanged: the callee and the parameter's storage.
    #[serde(default)]
    pub passed: Vec<FieldPass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct FieldPass {
    pub callee: u64,
    pub space: String,
    pub offset: u64,
    pub size: u32,
}

/// `address` is an offset in `space`, not necessarily a program virtual address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Storage {
    pub kind: StorageKind,
    pub space: Option<String>,
    /// Native address-space width in bytes. None means unavailable (including addressless dynamic storage).
    /// Interpret stack offset bit patterns using this width, not the target pointer width.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_size_bytes: Option<u32>,
    #[serde(with = "crate::variables::optional_hex_address")]
    pub address: Option<u64>,
    pub size: u32,
    /// Inclusive Ghidra definition/use-point selector ranges, not live ranges or instruction availability.
    /// Inputs commonly select entry-1; empty means unrestricted selection, None means unavailable metadata.
    #[serde(default)]
    pub use_ranges: Option<Vec<StorageUseRange>>,
    #[serde(default)]
    pub dynamic_hash: Option<u64>,
    /// Byte offset of this mapping within its owning symbol.
    #[serde(default)]
    pub symbol_offset: Option<u32>,
    /// False identifies a whole-symbol mapping, true a precision piece.
    #[serde(default)]
    pub is_piece: Option<bool>,
    #[serde(default)]
    pub join_logical_size: Option<u32>,
    /// Single-piece joins can convert floating precision; physical size need not equal logical size.
    #[serde(default)]
    pub pieces: Vec<StoragePiece>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StorageUseRange {
    pub space: String,
    #[serde(with = "crate::variables::hex_address")]
    pub start: u64,
    #[serde(with = "crate::variables::hex_address")]
    pub end: u64,
}

/// A physical join component; logical_offset is a byte offset in the target's endian order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct StoragePiece {
    pub kind: StorageKind,
    pub space: String,
    /// Width of this physical component's own address space, not its value size or the join space width.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_size_bytes: Option<u32>,
    #[serde(with = "crate::variables::hex_address")]
    pub address: u64,
    pub size: u32,
    pub logical_offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    Processor,
    Spacebase,
    Internal,
    Join,
    Constant,
    Fspec,
    Iop,
    Dynamic,
    Unknown,
}

/// One local-scope symbol, including every storage mapping (and split-storage piece).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Variable {
    pub name: String,
    pub data_type: TypeInfo,
    pub kind: VariableKind,
    pub storage: Vec<Storage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VariableKind {
    Parameter,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BasicBlock {
    pub index: u32,
    pub start: Option<u64>,
    /// Last recovered instruction start in the block's original address coverage.
    pub end: Option<u64>,
    pub successors: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Call {
    pub source: Option<u64>,
    pub target: Option<u64>,
    pub name: Option<String>,
    pub indirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<CallArgument>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<CallResult>,
    /// For a direct call given a constant first argument that returns a pointer: an allocation candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<NewObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_unavailable: Option<String>,
}

/// What a call given a constant first argument (`size`) returned, if it allocates: the direct callees' parameters
/// the new object is passed to, and the constant addresses stored in its first word (a vtable pointer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct NewObject {
    pub size: u64,
    #[serde(default)]
    pub passed: Vec<FieldPass>,
    #[serde(default)]
    pub first_word: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallArgument {
    /// Exact native CALL input slot (slot zero is the call destination).
    pub input_index: u32,
    /// Declared destination parameter, only for an unambiguous native scalar/pointer layout.
    pub parameter_index: Option<u32>,
    /// Where that parameter travels (with `parameter_index` only), to pair it with the callee's parameter storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_storage: Option<ArgumentStorage>,
    pub value: CallValue,
}

/// A call argument's storage: an address space, an offset in it and a size.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ArgumentStorage {
    pub space: String,
    pub address: u64,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallResult {
    pub value: CallValue,
    /// Every normal return carries this output through at most 16 same-width COPY/CAST operations.
    pub direct_return: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CallValue {
    pub status: CallValueStatus,
    pub data_type: Option<TypeInfo>,
    /// Owning symbol's native type, separate from a same-width CAST at the call input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_type: Option<TypeInfo>,
    /// Present only for one complete owning local/parameter symbol mapping.
    pub storage: Option<crate::VariableStorage>,
    pub raw_storage: Option<Storage>,
    pub display_name: Option<String>,
    pub type_locked: bool,
    pub global_address: Option<u64>,
    /// Object type at global_address. For GlobalAddress this is not the argument's owning symbol type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_object_type: Option<TypeInfo>,
    #[serde(default)]
    pub global_type_locked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallValueStatus {
    Unknown,
    Constant,
    Computed,
    Variable,
    Global,
    /// Address of a global object: data_type is the native pointer type; symbol_type is absent.
    GlobalAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct JumpTable {
    pub switch_address: Option<u64>,
    pub targets: Vec<u64>,
    pub partial: bool,
    #[serde(default)]
    /// Index-aligned unsigned raw switch-value bit patterns; null means no recovered explicit label.
    /// Empty means absent metadata. Signed interpretation requires operand width/signedness.
    pub case_values: Vec<Option<u64>>,
}

/// Parses the bounded JSON snapshot copied from a decompiler handle.
pub fn parse_results(text: &str) -> Result<StructuredResult, crate::Error> {
    if text.len() > MAX_RESULT_BYTES {
        return Err(crate::Error::Ghidra("structured result exceeds the 4 MiB limit".to_owned()));
    }
    serde_json::from_str(text)
        .map_err(|error| crate::Error::Ghidra(format!("invalid structured decompiler result: {error}")))
}
