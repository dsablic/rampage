use std::sync::atomic::AtomicBool;

use rampage_decompiler::DecompilerOptions;
use rampage_decompiler::worker::{
    PROTOCOL_VERSION, WorkerCodeMode, WorkerConfig, WorkerFunction, WorkerMapping, WorkerOptions, WorkerRequest,
    run_supervised,
};

use super::{
    Decompilation, DecompiledToken, NativeDecompileContext, context, float_results, go_abi, image, symbols, types,
};
use crate::{ApiError, Project, annotations::Annotations};

struct TypeInspection<'a> {
    query: Option<rampage_decompiler::worker::TypeQuery>,
    declarations: &'a [(String, Option<u32>)],
    extra_operations: &'a [rampage_decompiler::worker::WorkerOperation],
    hint_context: Option<&'a std::collections::BTreeSet<u64>>,
    /// And whether its functions' text and tokens are wanted.
    batch: Option<(rampage_decompiler::worker::WorkerBatch, bool)>,
}

/// Whether `error` says the worker cannot run any request (missing, from another build or protocol, or no
/// supervision here), rather than that this request failed in it: retrying smaller requests is no use.
pub(crate) fn worker_refused(error: &ApiError) -> bool {
    use rampage_decompiler::worker::WorkerError;
    let ApiError::Unavailable(message) = error else { return false };
    let io = |action| WorkerError::Io { action, source: std::io::Error::other("") }.to_string();
    [
        WorkerError::Protocol(String::new()).to_string(),
        io("spawn"),
        io("locate executable"),
        WorkerError::UnsupportedPlatform.to_string(),
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix.as_str()))
}

/// Decompiles `functions` (entry, name) in one worker process, each limited to `limit`, for their structured
/// results, and with `tokens` their text and tokens: no cache or lazily derived context. Also the language they were
/// decompiled as.
pub(crate) fn decompile_batch(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    functions: &[(u64, String)],
    limit: std::time::Duration,
    tokens: bool,
) -> Result<(Vec<rampage_decompiler::worker::WorkerBatchResult>, String), ApiError> {
    let binary = &project.binary;
    let functions = functions
        .iter()
        .map(|(address, name)| {
            let thumb = binary.has_code_modes()
                && context::mode_at(&binary.target(), &project.analysis()?.program.code_modes, *address);
            Ok(WorkerFunction { address: *address, name: name.clone(), thumb })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let count = u32::try_from(functions.len()).unwrap_or(u32::MAX);
    let mut config = config.clone();
    // Every function may take its whole limit; the usual timeout stays for setting the image up.
    config.timeout = config.timeout.saturating_add(limit.saturating_mul(count));
    let time_limit_ms = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX).max(1);
    let output = run(
        project,
        annotations,
        options,
        &config,
        None,
        &AtomicBool::new(false),
        TypeInspection {
            query: None,
            declarations: &[],
            extra_operations: &[],
            hint_context: None,
            batch: Some((rampage_decompiler::worker::WorkerBatch { functions, time_limit_ms }, tokens)),
        },
    )?;
    let results = output.batch.ok_or_else(|| ApiError::Unavailable("worker omitted batch results".to_owned()))?;
    Ok((results, output.language_id))
}

pub(super) fn decompile(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    function: Option<(u64, String)>,
    cancellation: &AtomicBool,
) -> Result<Decompilation, ApiError> {
    decompile_with_operations(
        project,
        annotations,
        options,
        config,
        function,
        NativeDecompileContext { cancellation: Some(cancellation), ..Default::default() },
    )
}

pub(super) fn decompile_with_operations(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    function: Option<(u64, String)>,
    context: NativeDecompileContext<'_>,
) -> Result<Decompilation, ApiError> {
    let never_cancelled = AtomicBool::new(false);
    let cancellation = context.cancellation.unwrap_or(&never_cancelled);
    let validate_only = function.is_none();
    let (address, name) = function.clone().unwrap_or_default();
    let output = run(
        project,
        annotations,
        options,
        config,
        function,
        cancellation,
        TypeInspection {
            query: None,
            declarations: &[],
            extra_operations: context.operations,
            hint_context: context.admitted,
            batch: None,
        },
    )?;
    let mut result = finish_output(output, address, name, validate_only)?;
    if !validate_only {
        crate::propagation::validate_replayed_targets(project, options, annotations, address, &result.structure)?;
    }
    let (_, limitations) = crate::propagation::replay_hints(project, options, annotations, Some(address))?;
    crate::propagation::append_limitations(&mut result.structure, limitations);
    result.recovery_status = result.structure.recovery_status();
    Ok(result)
}

pub(crate) fn query_types(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    query: rampage_decompiler::worker::TypeQuery,
    declarations: &[(String, Option<u32>)],
) -> Result<rampage_decompiler::worker::WorkerOutput, ApiError> {
    query_types_cancellable(project, annotations, options, config, query, declarations, &AtomicBool::new(false))
}

pub(crate) fn query_types_cancellable(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    query: rampage_decompiler::worker::TypeQuery,
    declarations: &[(String, Option<u32>)],
    cancellation: &AtomicBool,
) -> Result<rampage_decompiler::worker::WorkerOutput, ApiError> {
    run(
        project,
        annotations,
        options,
        config,
        None,
        cancellation,
        TypeInspection { query: Some(query), declarations, extra_operations: &[], hint_context: None, batch: None },
    )
}

/// The language and data organization the worker decompiles the program's code as, which import prototypes depend on.
/// It takes a worker of its own to tell; only the architecture, the options and the worker decide it, so it is asked
/// once for them.
fn import_context(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    cancellation: &AtomicBool,
) -> Result<(String, rampage_decompiler::DataOrganization), ApiError> {
    let key = format!("{options:?}\0{}", crate::decompile_cache::worker_stamp(config));
    let known = || project.import_context.lock().unwrap_or_else(|poison| poison.into_inner());
    // Another specification directory can come and go unseen.
    let kept = std::env::var_os("GHIDRA_INSTALL_DIR").is_none();
    if let Some((_, language_id, organization)) = known().as_ref().filter(|(known, ..)| kept && *known == key) {
        return Ok((language_id.clone(), *organization));
    }
    let query = rampage_decompiler::worker::TypeQuery::Inventory;
    let context = query_types_cancellable(project, annotations, options, config, query, &[], cancellation)?;
    let organization = rampage_decompiler::DataOrganization {
        pointer: context.data_organization.pointer,
        int: context.data_organization.int,
        long: context.data_organization.long,
    };
    *known() = Some((key, context.language_id.clone(), organization));
    Ok((context.language_id, organization))
}

fn run(
    project: &Project,
    annotations: &Annotations,
    options: &DecompilerOptions,
    config: &WorkerConfig,
    function: Option<(u64, String)>,
    cancellation: &AtomicBool,
    inspection: TypeInspection<'_>,
) -> Result<rampage_decompiler::worker::WorkerOutput, ApiError> {
    let TypeInspection { query: type_query, declarations, extra_operations, hint_context, batch } = inspection;
    crate::debug_type_import::validate_replay_source(project, annotations)?;
    crate::debug_type_import::validate_options(annotations, options)?;
    crate::debug_layout_import::validate_replay_source(project, annotations)?;
    let validate_only = function.is_none() && batch.is_none();
    // One function decompiled: hints may be planned for it alone.
    let single = function.is_some();
    let (address, name) = function.unwrap_or_default();
    let started = std::time::Instant::now();
    let check = || {
        if cancellation.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ApiError::Unavailable("decompilation cancelled".to_owned()));
        }
        if started.elapsed() >= config.timeout {
            return Err(ApiError::Unavailable("decompilation timed out while preparing worker input".to_owned()));
        }
        Ok(())
    };
    check()?;
    let binary = &project.binary;
    let mappings = image::regions_with_peripherals(binary, annotations)?
        .iter()
        .map(|region| {
            check()?;
            let mut hex_bytes = String::with_capacity(region.bytes.len() * 2);
            for part in region.bytes.chunks(1 << 20) {
                check()?;
                rampage_arch::hex::push_bytes(&mut hex_bytes, part);
            }
            Ok::<_, ApiError>(WorkerMapping {
                base: region.base,
                hex_bytes,
                size: region.size,
                readable: region.readable,
                writable: region.writable,
                executable: region.executable,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let modes = if binary.has_code_modes() {
        context::arm_points(binary, &project.analysis()?.program.code_modes)
    } else {
        Vec::new()
    };
    let thumb =
        binary.has_code_modes() && context::mode_at(&binary.target(), &project.analysis()?.program.code_modes, address);
    crate::debug_layout_import::validate_replay_source(project, annotations)?;
    let mut operations = symbols::plan(project, annotations)?;
    if type_query.is_none() && symbols::requires_import_context(&operations) {
        let (language_id, organization) = import_context(project, annotations, options, config, cancellation)?;
        symbols::specialize_imports(annotations, options, &language_id, organization, &mut operations)?;
    } else if type_query.is_some() {
        // A model-only child query must not install an OS-specific fallback before its context is known.
        operations.retain(|operation| {
            !matches!(operation,
            rampage_decompiler::worker::WorkerOperation::RuntimePrototype { name, .. }
                if matches!(name.trim_start_matches('_'), "recv" | "CreateFileW")
                    || name.starts_with("_recv@") || name.starts_with("_CreateFileW@"))
        });
    }
    let go = go_abi::plan(project, annotations, options);
    operations.extend(types::plan(project, annotations, &go.types)?);
    operations.extend(go.prototypes);
    operations.extend(crate::variables::plan(project, annotations, None)?);
    operations.extend(if let Some(context) = hint_context {
        crate::propagation::hint_operations_in_context(project, options, annotations, context)?
    } else {
        crate::propagation::hint_operations(project, options, annotations, single.then_some(address))?
    });
    let decompiled: Vec<u64> = match &batch {
        Some((batch, _)) => batch.functions.iter().map(|function| function.address).collect(),
        None if single => vec![address],
        None => Vec::new(),
    };
    operations.extend(float_results::plan(project, &decompiled));
    operations.extend_from_slice(extra_operations);
    operations.extend(declarations.iter().map(|(declarations, packing)| {
        rampage_decompiler::worker::WorkerOperation::TypeLibrary {
            declarations: declarations.clone(),
            packing: *packing,
        }
    }));
    let querying_types = type_query.is_some();
    let getting_type = matches!(type_query, Some(rampage_decompiler::worker::TypeQuery::Get { .. }));
    let request = WorkerRequest {
        version: PROTOCOL_VERSION,
        build: rampage_decompiler::worker::WORKER_BUILD.to_owned(),
        arch: binary.arch.to_string(),
        big_endian: binary.big_endian,
        options: WorkerOptions {
            platform: match options.platform {
                rampage_decompiler::Platform::Default => "default",
                rampage_decompiler::Platform::Windows => "windows",
                rampage_decompiler::Platform::Darwin => "darwin",
            }
            .to_owned(),
            compiler: options.compiler.clone(),
            arm_be8: options.arm_be8,
        },
        mappings,
        code_modes: modes.into_iter().map(|(address, thumb)| WorkerCodeMode { address, thumb }).collect(),
        operations,
        decompile: WorkerFunction { address, name: name.clone(), thumb },
        tokens: batch.as_ref().is_none_or(|(_, tokens)| *tokens),
        validate_only,
        type_query,
        batch: batch.map(|(batch, _)| batch),
    };
    check()?;
    let mut remaining = config.clone();
    remaining.timeout = config.timeout.saturating_sub(started.elapsed());
    let output = run_supervised(&request, &remaining, Some(cancellation)).map_err(|error| match error {
        rampage_decompiler::worker::WorkerError::Decompile(message)
            if super::hint_context_error(&message).is_some() =>
        {
            super::hint_context_error(&message).expect("classified native context refusal")
        }
        // An unknown name is not found, as in the in-process engine, so get_type goes on to DWARF and Go metadata.
        rampage_decompiler::worker::WorkerError::Decompile(message)
            if getting_type
                && message.strip_prefix("decompiler: ").unwrap_or(&message).starts_with("Unknown named type: ") =>
        {
            ApiError::NotFound(message)
        }
        rampage_decompiler::worker::WorkerError::Decompile(message) if querying_types => ApiError::Invalid(message),
        // A worker from another build refuses before decompiling (WorkerError::Protocol): it is unavailable.
        error => ApiError::Unavailable(error.to_string()),
    })?;
    crate::type_library::validate_profile_replay(
        annotations,
        options,
        rampage_decompiler::DataOrganization {
            pointer: output.data_organization.pointer,
            int: output.data_organization.int,
            long: output.data_organization.long,
        },
        &output.language_id,
    )?;
    crate::debug_layout_import::validate_replay_source(project, annotations)?;
    crate::debug_type_import::validate_replay_source(project, annotations)?;
    Ok(output)
}

pub(super) fn finish_output(
    output: rampage_decompiler::worker::WorkerOutput,
    address: u64,
    name: String,
    validate_only: bool,
) -> Result<Decompilation, ApiError> {
    let tokens = output
        .tokens
        .unwrap_or_default()
        .into_iter()
        .map(|token| DecompiledToken { text: token.text, kind: token.kind, address: token.address, span: token.span })
        .collect();
    let structure = if validate_only {
        rampage_decompiler::StructuredResult::empty()
    } else {
        output.structure.ok_or_else(|| ApiError::Unavailable("worker omitted structured result".to_owned()))?
    };
    let variables = crate::variables::descriptors(&structure);
    Ok(Decompilation {
        address,
        name,
        code: output.text,
        language_id: output.language_id,
        tokens,
        recovery_status: structure.recovery_status(),
        structure,
        variables,
    })
}

/// One function's decompilation out of a batch that asked for tokens; `None` where it failed, or another run with more
/// time may give a better one.
pub(super) fn finish_batched(
    result: rampage_decompiler::worker::WorkerBatchResult,
    name: &str,
    language_id: &str,
) -> Option<Decompilation> {
    let text = result.text.filter(|text| !text.starts_with(rampage_decompiler::ARGUMENT_SEARCH_UNFINISHED))?;
    let output = rampage_decompiler::worker::WorkerOutput {
        type_declarations: None,
        type_inventory: None,
        text,
        language_id: language_id.to_owned(),
        data_organization: rampage_decompiler::worker::WorkerDataOrganization { pointer: 0, int: 0, long: 0 },
        tokens: Some(result.tokens?),
        structure: Some(result.structure?),
        batch: None,
    };
    finish_output(output, result.address, name.to_owned(), false).ok()
}

#[cfg(test)]
mod tests {
    use rampage_decompiler::worker::WorkerError;

    use super::worker_refused;
    use crate::ApiError;

    #[test]
    fn a_refusing_worker_is_told_apart_from_a_failed_request() {
        let unavailable = |error: WorkerError| ApiError::Unavailable(error.to_string());
        assert!(worker_refused(&unavailable(WorkerError::Protocol("unsupported response version".to_owned()))));
        assert!(worker_refused(&unavailable(WorkerError::Io {
            action: "spawn",
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        })));
        assert!(!worker_refused(&unavailable(WorkerError::Timeout)));
        assert!(!worker_refused(&unavailable(WorkerError::MemoryLimit { limit: 1 })));
        assert!(!worker_refused(&ApiError::Invalid("invalid worker protocol: x".to_owned())));
    }
}
