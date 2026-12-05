// This file is a Rust port of part of the Swift project's demangler:
// include/swift/Demangling/Demangle.h, Demangler.h and DemangleNodes.def and the node and node-factory parts
// of lib/Demangling/Demangler.cpp, at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.

//! Demangling tree nodes: the node kinds of `DemangleNodes.def` and an arena ([`NodeFactory`]) that holds them.
//!
//! As in the C++ demangler, a node is shared wherever a mangling substitution refers back to it, so the tree is a
//! DAG; nodes are addressed by [`NodeId`] into the arena.

macro_rules! node_kinds {
    ($($name:ident,)*) => {
        /// A demangling node kind, one per `NODE`/`CONTEXT_NODE` entry of `DemangleNodes.def` (and the
        /// reference-storage kinds `Weak`, `Unowned` and `Unmanaged` it includes).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind {
            $($name,)*
        }

        impl Kind {
            /// The kind's name as `DemangleNodes.def` spells it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Kind::$name => stringify!($name),)*
                }
            }
        }
    };
}

node_kinds! {
    Allocator,
    AnonymousContext,
    AnyProtocolConformanceList,
    ArgumentTuple,
    AssociatedType,
    AssociatedTypeRef,
    AssociatedTypeMetadataAccessor,
    DefaultAssociatedTypeMetadataAccessor,
    AccessorAttachedMacroExpansion,
    AssociatedTypeWitnessTableAccessor,
    BaseWitnessTableAccessor,
    AutoClosureType,
    BodyAttachedMacroExpansion,
    BoundGenericClass,
    BoundGenericEnum,
    BoundGenericStructure,
    BoundGenericProtocol,
    BoundGenericOtherNominalType,
    BoundGenericTypeAlias,
    BoundGenericFunction,
    BuiltinTypeName,
    BuiltinTupleType,
    BuiltinFixedArray,
    BuiltinBorrow,
    CFunctionPointer,
    ClangType,
    Class,
    ClassMetadataBaseOffset,
    ConcreteProtocolConformance,
    PackProtocolConformance,
    ConformanceAttachedMacroExpansion,
    Constructor,
    CoroutineContinuationPrototype,
    Deallocator,
    DeclContext,
    DefaultArgumentInitializer,
    DependentAssociatedConformance,
    DependentAssociatedTypeRef,
    DependentGenericConformanceRequirement,
    DependentGenericParamCount,
    DependentGenericParamType,
    DependentGenericSameTypeRequirement,
    DependentGenericSameShapeRequirement,
    DependentGenericLayoutRequirement,
    DependentGenericParamPackMarker,
    DependentGenericSignature,
    DependentGenericType,
    DependentMemberType,
    DependentPseudogenericSignature,
    DependentProtocolConformanceRoot,
    DependentProtocolConformanceInherited,
    DependentProtocolConformanceAssociated,
    DependentProtocolConformanceOpaque,
    Destructor,
    DidSet,
    Directness,
    DistributedThunk,
    DistributedAccessor,
    DynamicAttribute,
    DirectMethodReferenceAttribute,
    DynamicSelf,
    DynamicallyReplaceableFunctionImpl,
    DynamicallyReplaceableFunctionKey,
    DynamicallyReplaceableFunctionVar,
    Enum,
    EnumCase,
    ErrorType,
    EscapingAutoClosureType,
    NoEscapeFunctionType,
    ConcurrentFunctionType,
    GlobalActorFunctionType,
    DifferentiableFunctionType,
    ExistentialMetatype,
    ExplicitClosure,
    Extension,
    ExtensionAttachedMacroExpansion,
    FieldOffset,
    FreestandingMacroExpansion,
    FullTypeMetadata,
    Function,
    FunctionSignatureSpecialization,
    FunctionSignatureSpecializationParam,
    FunctionSignatureSpecializationReturn,
    FunctionSignatureSpecializationParamKind,
    FunctionSignatureSpecializationParamPayload,
    FunctionType,
    ConstrainedExistential,
    ConstrainedExistentialRequirementList,
    ConstrainedExistentialSelf,
    GenericPartialSpecialization,
    GenericPartialSpecializationNotReAbstracted,
    GenericProtocolWitnessTable,
    GenericProtocolWitnessTableInstantiationFunction,
    ResilientProtocolWitnessTable,
    GenericSpecialization,
    GenericSpecializationNotReAbstracted,
    GenericSpecializationInResilienceDomain,
    GenericSpecializationParam,
    GenericSpecializationPrespecialized,
    InlinedGenericFunction,
    GenericTypeMetadataPattern,
    Getter,
    Global,
    GlobalGetter,
    Identifier,
    Index,
    IVarInitializer,
    IVarDestroyer,
    ImplEscaping,
    ImplConvention,
    ImplDifferentiabilityKind,
    ImplNonisolatedNonsendingIsolation,
    ImplErasedIsolation,
    ImplSendingResult,
    ImplParameterResultDifferentiability,
    ImplParameterSending,
    ImplParameterIsolated,
    ImplParameterImplicitLeading,
    ImplFunctionAttribute,
    ImplFunctionConvention,
    ImplFunctionConventionName,
    ImplFunctionType,
    ImplCoroutineKind,
    ImplInvocationSubstitutions,
    ImplicitClosure,
    ImplParameter,
    ImplPatternSubstitutions,
    ImplResult,
    ImplYield,
    ImplErrorResult,
    InOut,
    InfixOperator,
    Initializer,
    InitAccessor,
    Isolated,
    IsolatedDeallocator,
    Sending,
    IsolatedAnyFunctionType,
    NonIsolatedCallerFunctionType,
    SendingResultFunctionType,
    KeyPathGetterThunkHelper,
    KeyPathSetterThunkHelper,
    KeyPathUnappliedMethodThunkHelper,
    KeyPathAppliedMethodThunkHelper,
    KeyPathEqualsThunkHelper,
    KeyPathHashThunkHelper,
    LazyProtocolWitnessTableAccessor,
    LazyProtocolWitnessTableCacheVariable,
    LocalDeclName,
    Macro,
    MacroExpansionLoc,
    MacroExpansionUniqueName,
    MaterializeForSet,
    MemberAttachedMacroExpansion,
    MemberAttributeAttachedMacroExpansion,
    MergedFunction,
    Metatype,
    MetatypeRepresentation,
    Metaclass,
    MethodLookupFunction,
    ObjCMetadataUpdateFunction,
    ObjCResilientClassStub,
    FullObjCResilientClassStub,
    ModifyAccessor,
    YieldingMutateAccessor,
    Module,
    NativeOwningAddressor,
    NativeOwningMutableAddressor,
    NativePinningAddressor,
    NativePinningMutableAddressor,
    NominalTypeDescriptor,
    NominalTypeDescriptorRecord,
    NonObjCAttribute,
    Number,
    ObjCAsyncCompletionHandlerImpl,
    CheckedObjCAsyncCompletionHandlerImpl,
    ObjCAttribute,
    ObjCBlock,
    EscapingObjCBlock,
    OtherNominalType,
    OwningAddressor,
    OwningMutableAddressor,
    PartialApplyForwarder,
    PartialApplyObjCForwarder,
    PeerAttachedMacroExpansion,
    PostfixOperator,
    PreambleAttachedMacroExpansion,
    PrefixOperator,
    PrivateDeclName,
    PropertyDescriptor,
    PropertyWrapperBackingInitializer,
    PropertyWrappedFieldInitAccessor,
    PropertyWrapperInitFromProjectedValue,
    Protocol,
    ProtocolSymbolicReference,
    ProtocolConformance,
    ProtocolConformanceRefInTypeModule,
    ProtocolConformanceRefInProtocolModule,
    ProtocolConformanceRefInOtherModule,
    ProtocolDescriptor,
    ProtocolDescriptorRecord,
    ProtocolConformanceDescriptor,
    ProtocolConformanceDescriptorRecord,
    ProtocolList,
    ProtocolListWithClass,
    ProtocolListWithAnyObject,
    ProtocolSelfConformanceDescriptor,
    ProtocolSelfConformanceWitness,
    ProtocolSelfConformanceWitnessTable,
    ProtocolWitness,
    ProtocolWitnessTable,
    ProtocolWitnessTableAccessor,
    ProtocolWitnessTablePattern,
    ReabstractionThunk,
    ReabstractionThunkHelper,
    ReabstractionThunkHelperWithSelf,
    ReabstractionThunkHelperWithGlobalActor,
    ReadAccessor,
    YieldingBorrowAccessor,
    RelatedEntityDeclName,
    RetroactiveConformance,
    ReturnType,
    Shared,
    Owned,
    SILBoxType,
    SILBoxTypeWithLayout,
    SILBoxLayout,
    SILBoxMutableField,
    SILBoxImmutableField,
    Setter,
    SpecializationPassID,
    IsSerialized,
    Static,
    Structure,
    Subscript,
    Suffix,
    ThinFunctionType,
    Tuple,
    TupleElement,
    TupleElementName,
    Pack,
    SILPackDirect,
    SILPackIndirect,
    PackExpansion,
    PackElement,
    PackElementLevel,
    Type,
    TypeSymbolicReference,
    TypeAlias,
    TypeList,
    TypeMangling,
    TypeMetadata,
    TypeMetadataAccessFunction,
    TypeMetadataCompletionFunction,
    TypeMetadataInstantiationCache,
    TypeMetadataInstantiationFunction,
    TypeMetadataSingletonInitializationCache,
    TypeMetadataDemanglingCache,
    // Not in swift-6.4.2-RELEASE: Apple's 6.4.2 toolchain mangles `MR` (see demangler.rs).
    TypeMetadataMangledNameRef,
    TypeMetadataLazyCache,
    UncurriedFunctionType,
    UnknownIndex,
    Weak,
    Unowned,
    Unmanaged,
    UnsafeAddressor,
    UnsafeMutableAddressor,
    ValueWitness,
    ValueWitnessTable,
    Variable,
    VTableThunk,
    VTableAttribute,
    WillSet,
    ReflectionMetadataBuiltinDescriptor,
    ReflectionMetadataFieldDescriptor,
    ReflectionMetadataAssocTypeDescriptor,
    ReflectionMetadataSuperclassDescriptor,
    GenericTypeParamDecl,
    CurryThunk,
    SILThunkIdentity,
    DispatchThunk,
    MethodDescriptor,
    ProtocolRequirementsBaseDescriptor,
    AssociatedConformanceDescriptor,
    DefaultAssociatedConformanceAccessor,
    BaseConformanceDescriptor,
    AssociatedTypeDescriptor,
    AsyncAnnotation,
    ThrowsAnnotation,
    TypedThrowsAnnotation,
    EmptyList,
    FirstElementMarker,
    VariadicMarker,
    OutlinedBridgedMethod,
    OutlinedCopy,
    OutlinedConsume,
    OutlinedRetain,
    OutlinedRelease,
    OutlinedInitializeWithTake,
    OutlinedInitializeWithCopy,
    OutlinedAssignWithTake,
    OutlinedAssignWithCopy,
    OutlinedDestroy,
    OutlinedVariable,
    OutlinedReadOnlyObject,
    AssocTypePath,
    LabelList,
    ModuleDescriptor,
    ExtensionDescriptor,
    AnonymousDescriptor,
    AssociatedTypeGenericParamRef,
    SugaredOptional,
    SugaredArray,
    SugaredDictionary,
    SugaredInlineArray,
    SugaredParen,
    AccessorFunctionReference,
    OpaqueType,
    OpaqueTypeDescriptorSymbolicReference,
    OpaqueTypeDescriptor,
    OpaqueTypeDescriptorRecord,
    OpaqueTypeDescriptorAccessor,
    OpaqueTypeDescriptorAccessorImpl,
    OpaqueTypeDescriptorAccessorKey,
    OpaqueTypeDescriptorAccessorVar,
    OpaqueReturnType,
    OpaqueReturnTypeOf,
    CanonicalSpecializedGenericMetaclass,
    CanonicalSpecializedGenericTypeMetadataAccessFunction,
    MetadataInstantiationCache,
    NoncanonicalSpecializedGenericTypeMetadata,
    NoncanonicalSpecializedGenericTypeMetadataCache,
    GlobalVariableOnceFunction,
    GlobalVariableOnceToken,
    GlobalVariableOnceDeclList,
    CanonicalPrespecializedGenericTypeCachingOnceToken,
    AsyncFunctionPointer,
    AutoDiffFunction,
    AutoDiffFunctionKind,
    AutoDiffSelfReorderingReabstractionThunk,
    AutoDiffSubsetParametersThunk,
    AutoDiffDerivativeVTableThunk,
    DifferentiabilityWitness,
    NoDerivative,
    IndexSubset,
    AsyncAwaitResumePartialFunction,
    AsyncSuspendResumePartialFunction,
    AccessibleFunctionRecord,
    CompileTimeLiteral,
    BackDeploymentThunk,
    BackDeploymentFallback,
    ExtendedExistentialTypeShape,
    Uniquable,
    UniqueExtendedExistentialTypeShapeSymbolicReference,
    NonUniqueExtendedExistentialTypeShapeSymbolicReference,
    SymbolicExtendedExistentialType,
    DroppedArgument,
    HasSymbolQuery,
    OpaqueReturnTypeIndex,
    OpaqueReturnTypeParent,
    OutlinedEnumTagStore,
    OutlinedEnumProjectDataForLoad,
    OutlinedEnumGetTag,
    AsyncRemoved,
    RepresentationChanged,
    ObjectiveCProtocolSymbolicReference,
    OutlinedInitializeWithTakeNoValueWitness,
    OutlinedInitializeWithCopyNoValueWitness,
    OutlinedAssignWithTakeNoValueWitness,
    OutlinedAssignWithCopyNoValueWitness,
    OutlinedDestroyNoValueWitness,
    DependentGenericInverseConformanceRequirement,
    Integer,
    NegativeInteger,
    DependentGenericParamValueMarker,
    CoroFunctionPointer,
    DefaultOverride,
    ConstValue,
    BorrowAccessor,
    MutateAccessor,
}

/// Whether nodes of `kind` are contexts (`CONTEXT_NODE` in `DemangleNodes.def`, plus `BuiltinTupleType`).
pub fn is_context(kind: Kind) -> bool {
    use Kind::*;
    matches!(
        kind,
        Allocator
            | AnonymousContext
            | Class
            | Constructor
            | Deallocator
            | DefaultArgumentInitializer
            | Destructor
            | DidSet
            | Enum
            | ExplicitClosure
            | Extension
            | Function
            | Getter
            | GlobalGetter
            | IVarInitializer
            | IVarDestroyer
            | ImplicitClosure
            | Initializer
            | InitAccessor
            | IsolatedDeallocator
            | MaterializeForSet
            | ModifyAccessor
            | YieldingMutateAccessor
            | Module
            | NativeOwningAddressor
            | NativeOwningMutableAddressor
            | NativePinningAddressor
            | NativePinningMutableAddressor
            | OtherNominalType
            | OwningAddressor
            | OwningMutableAddressor
            | PropertyWrapperBackingInitializer
            | PropertyWrappedFieldInitAccessor
            | PropertyWrapperInitFromProjectedValue
            | Protocol
            | ProtocolSymbolicReference
            | ReadAccessor
            | YieldingBorrowAccessor
            | Setter
            | Static
            | Structure
            | Subscript
            | TypeSymbolicReference
            | TypeAlias
            | UnsafeAddressor
            | UnsafeMutableAddressor
            | Variable
            | WillSet
            | OpaqueReturnTypeOf
            | AutoDiffFunction
            | BorrowAccessor
            | MutateAccessor
            | BuiltinTupleType
    )
}
