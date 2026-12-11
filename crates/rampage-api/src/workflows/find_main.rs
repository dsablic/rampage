//! `find_main`: locates the program's own entry logic past the runtime startup code, from symbols when present
//! and otherwise from startup-code heuristics that are stated as heuristics, then profiles the best candidate.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};

use rampage_arch::{Arch, Flow};
use rampage_capabilities::names;
use rampage_loaders::{Details, Format};
use serde_json::{Value, json};

use super::registry::{Workflow, WorkflowOptions};
use super::{Confidence, Excerpt, Finding, ReportLimits, Section, WorkflowReport, api_matches, is_default_name, quote};
use crate::tools::Group;
use crate::{ApiError, DisassemblyLine, Project, SignatureMatch, XrefQuery};

/// Symbol names that conventionally mark a program's entry logic, most specific first: in a cgo binary `main` is
/// the Go runtime's C entry stub and `main.main` the program's own logic.
const ENTRY_SYMBOLS: [&str; 8] =
    ["main.main", "main", "_main", "wmain", "_wmain", "WinMain", "wWinMain", "_WinMain@16"];
/// Calls through which a C runtime ends the process with main's return value (patterns, see `api_matches`;
/// `_exit` and `_cexit` normalize to these).
const EXIT_NAMES: [&str; 2] = ["exit", "cexit"];
/// The C runtime functions whose first argument is main (patterns, see `api_matches`).
const LIBC_START_MAIN: [&str; 2] = ["libc_start_main", "uclibc_main"];
/// Instructions decoded per startup stub, and stubs followed from the entry point.
const STUB_INSTRUCTIONS: usize = 64;
const STUB_DEPTH: usize = 3;
/// How far before a CRT exit call the call to main is looked for.
const EXIT_LOOKBACK: usize = 16;
/// Functions reached from the entry point that are searched for the CRT exit pattern.
const CRT_FUNCTIONS: usize = 8;
const PREVIEW_LINES: usize = 60;
/// References read from the candidate when profiling it.
const PROFILE_REFERENCES: usize = 1000;
/// Calls below a callee or static initializer whose strings its finding lists.
const STARTUP_DEPTH: usize = 1;

pub(super) struct Candidate {
    pub(super) address: u64,
    pub(super) confidence: Confidence,
    pub(super) source: &'static str,
    pub(super) observation: String,
    pub(super) evidence: Vec<String>,
}

fn is_libc_start_main(name: &str) -> bool {
    LIBC_START_MAIN.iter().any(|pattern| api_matches(pattern, name))
}

/// The register an instruction writes, read from its text (`mov rdi, ...` writes `rdi`).
fn destination(text: &str) -> Option<&str> {
    let (_, operands) = text.split_once(' ')?;
    Some(operands.split(',').next()?.trim())
}

/// Puts each branch's delay-slot instruction (MIPS, SPARC) before the branch, in the order they take effect.
fn delay_slots_first(lines: &mut [DisassemblyLine], arch: Arch) {
    if arch.delay_slots() != 1 {
        return;
    }
    let mut index = 0;
    while index + 1 < lines.len() {
        if lines[index].flow != Flow::Next {
            lines.swap(index, index + 1);
            index += 1;
        }
        index += 1;
    }
}

/// The registers that carry a call's first pointer argument under the ELF ABIs modelled here.
fn first_argument_registers(arch: Arch) -> Option<&'static [&'static str]> {
    match arch {
        Arch::X86_64 => Some(&["rdi", "edi"]),
        Arch::Aarch64 => Some(&["x0"]),
        Arch::Mips | Arch::Mips64 => Some(&["$a0"]),
        // glibc's ARM `_start` loads main from a literal pool: `ldr r0, =main` (`a1` in its APCS spelling).
        Arch::Arm => Some(&["r0", "a1"]),
        _ => None,
    }
}

/// Whether `lines` (the instructions just before a call) load the first three Windows x64 argument registers, as
/// a CRT does for `main(argc, argv, envp)`.
fn main_arguments_loaded(lines: &[DisassemblyLine]) -> bool {
    let written: Vec<&str> = lines.iter().filter_map(|line| destination(&line.text)).collect();
    [["ecx", "rcx"], ["edx", "rdx"], ["r8d", "r8"]].iter().all(|names| names.iter().any(|name| written.contains(name)))
}

fn describe(line: &DisassemblyLine) -> String {
    match &line.comment {
        Some(comment) => format!("{:#x}: {}  ; {comment}", line.address, line.text),
        None => format!("{:#x}: {}", line.address, line.text),
    }
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct FindMainArgs {
    /// Findings per report section (default 25, at most 200); a cut section says so.
    max_per_section: Option<usize>,
    /// A decompilation preview of the best candidate (default true).
    decompile: Option<bool>,
}

pub struct FindMain;

impl Workflow for FindMain {
    fn name(&self) -> &'static str {
        "find_main"
    }

    fn summary(&self) -> &'static str {
        "Locate the program's own entry logic past the runtime startup code"
    }

    fn description(&self) -> &'static str {
        "Locate the program's own entry logic past runtime startup: entry symbols (main, WinMain, main.main), \
         else stated heuristics (__libc_start_main's first argument, MinGW's call before exit, Mach-O LC_MAIN, \
         a Cortex-M or A/R reset path's final call, ESP-IDF app_main) with confidence and evidence. \
         Profiles the best candidate: size, calls, strings, a decompilation preview."
    }

    fn group(&self) -> Group {
        Group::Core
    }

    fn input_schema(&self) -> Value {
        crate::tools::schema::<FindMainArgs>()
    }

    fn options(&self, input: Value) -> Result<WorkflowOptions, String> {
        let args: FindMainArgs = crate::tools::arguments(input)?;
        Ok(WorkflowOptions {
            limits: ReportLimits::checked(args.max_per_section)?,
            decompile: args.decompile.unwrap_or(true),
            ..WorkflowOptions::default()
        })
    }

    fn run(&self, project: &Project, options: &WorkflowOptions) -> Result<WorkflowReport, ApiError> {
        project.find_main(options.limits, options.decompile)
    }
}

impl Project {
    /// Locates the most likely start of the program's own logic and profiles it. Symbols are trusted first; the
    /// startup heuristics only propose candidates, each with the instructions it rests on.
    pub fn find_main(&self, limits: ReportLimits, decompile: bool) -> Result<WorkflowReport, ApiError> {
        let mut report = WorkflowReport::new("find_main", self);
        let mut candidates = self.symbol_candidates();
        if self.binary.format == Format::Elf {
            match first_argument_registers(self.binary.arch) {
                Some(registers) => {
                    let found = self.libc_start_candidate(registers)?;
                    let pie = matches!(&self.binary.details, Details::Elf(elf) if elf.pie);
                    if found.is_none() && pie && self.binary.arch == Arch::Arm {
                        report.limitation(
                            "A position-independent glibc ARM `_start` loads main through the GOT (a pool word \
                             holding main's GOT offset, then `ldr r0, [sl, r0]`), which the __libc_start_main \
                             heuristic does not follow.",
                        );
                    }
                    candidates.extend(found);
                }
                None => report.limitation(format!(
                    "The __libc_start_main heuristic models x86-64, AArch64, MIPS and 32-bit ARM argument registers only, not {}.",
                    self.binary.arch
                )),
            }
        }
        if self.binary.format == Format::Pe {
            let mingw = self.detect_tools(None)?.detections.iter().any(|detection| detection.name.contains("MinGW"));
            if mingw {
                candidates.extend(self.mingw_candidates()?);
            } else {
                report.limitation(
                    "No MinGW toolchain signature matched; the MSVC CRT startup chain is not modelled, so without a \
                     symbol no PE heuristic candidate is proposed.",
                );
            }
        }
        candidates.extend(self.macho_entry_candidate());
        let cortex_m = self.binary.raw_code_image().is_some() && self.binary.m_profile();
        let mut walk = super::find_main_cortex_m::Walk::new();
        if cortex_m {
            candidates.extend(self.cortex_m_candidates(&mut walk)?);
        }
        let a_profile = self.binary.raw_code_image().is_some_and(|raw| raw.profile().a_profile());
        if a_profile {
            candidates.extend(self.cortex_a_candidates(&mut walk)?);
        }
        let raw_mips = self.binary.raw_code_image().is_some_and(|raw| raw.profile().mips());
        if raw_mips {
            candidates.extend(self.mips_reset_candidate()?);
        }
        let xtensa = self.binary.arch == Arch::Xtensa;
        if xtensa {
            candidates.extend(self.esp_idf_main_candidates()?);
        }
        let mut candidates = merge(candidates);
        if let Some(best) = candidates.first_mut()
            && let Some((bytes, blocks)) = self.function_size(best.address)?
        {
            best.observation.push_str(&format!(" ({bytes} bytes in {blocks} blocks)"));
        }
        if let Some(best) = candidates.first_mut()
            && let Some(at) = self.undecodable_end(best.address)?
        {
            best.evidence.push(format!(
                "Its body runs into bytes that do not decode at {at:#x}: discovery stopped there, so code after it \
                 (an unrecognised jump table or instruction) is missing from this function."
            ));
        }

        let mut found = Section::new("Candidates", limits);
        for candidate in &candidates {
            found.push(
                Finding::new(candidate.source, candidate.confidence, candidate.observation.clone())
                    .at(candidate.address)
                    .evidence(candidate.evidence.iter().cloned()),
            );
        }
        report.sections.push(found);
        self.initializers(&mut report, limits);

        match candidates.first() {
            Some(best) => {
                let name = self.function_name(best.address);
                // Its size says at a glance whether it is a dispatcher or a thunk.
                let size = self
                    .function_size(best.address)?
                    .map_or_else(String::new, |(bytes, blocks)| format!("{bytes} bytes in {blocks} blocks; "));
                report.summary.push(format!(
                    "Most likely entry logic: `{name}` at {:#x} ({size}{} confidence, from {}).",
                    best.address,
                    best.confidence.as_str(),
                    best.source
                ));
                if candidates.len() > 1 {
                    report.summary.push(format!("{} distinct candidates were proposed.", candidates.len()));
                }
                self.profile(&mut report, best.address, limits)?;
                if decompile {
                    report.sections.push(self.preview(best.address, limits));
                }
                let at = format!("{:#x}", best.address);
                report.step("decompile", json!({ "at": at }), "Read the candidate's logic in full.");
                report.step("xrefs", json!({ "from": at }), "List everything the candidate references.");
                if is_default_name(&name, best.address) && best.confidence >= Confidence::Medium {
                    report.step(
                        "rename",
                        json!({ "at": at, "name": "main" }),
                        "Record the finding once the decompilation agrees that this is the program's main logic.",
                    );
                }
            }
            None if let Some(reset) = self.raw_reset_vector().filter(|_| cortex_m && self.binary.entry.is_none()) => {
                report.summary.push(format!(
                    "No main candidate found: the project has no entry, so there is no reset handler to follow, but \
                     the image starts with a Cortex-M vector table whose Reset handler is {:#x}. Reopen with \
                     \"vector_table\": true in `raw` (it makes the Reset handler the entry and seeds the handlers), \
                     then run find_main again.",
                    reset & !1
                ));
                report.step(
                    "disassemble",
                    json!({ "at": format!("{:#x}", reset & !1) }),
                    "Read the reset handler meanwhile: its last call before an endless loop is usually main.",
                );
            }
            None => {
                report.summary.push(
                    "No main candidate found: no entry symbol, and no modelled startup pattern matched.".to_owned(),
                );
                if self.binary.entry.is_some() {
                    report.step("disassemble", json!({}), "Read the startup code at the entry point by hand.");
                }
                report.step("list_functions", json!({}), "Look for a plausible main among the discovered functions.");
            }
        }

        if let Some(limitation) = walk.limitation() {
            report.limitation(limitation);
        }
        if cortex_m {
            report.limitation(
                "Raw Cortex-M: the reset handler is followed (through scatter-load's jump into copied code and a \
                 trampoline that loads the next address) to the first call that never returns, or to the code that \
                 starts the scheduler (svc, PendSV through ICSR). A main that returns, startup code reached only \
                 through registers, or a scheduler started another way is not found.",
            );
        } else if a_profile {
            report.limitation(
                "Raw A/R-profile ARM: the entry's last unconditional call before the endless loop it parks in, or \
                 one that never returns (the call before it when that is an exit taking its result), else the \
                 largest function it calls once. Conditional calls are skipped. Startup that reaches its C code by a \
                 jump, through a register or from an earlier boot stage is not followed.",
            );
        } else if raw_mips {
            report.limitation(
                "Raw MIPS: the reset code at the entry is followed through jumps taken before $sp is set (`b reset` \
                 over the exception vectors) to the first forward jump after it or into kseg0 (`la $t0, f; jr $t0`); \
                 startup that reaches its C code by a call or through a table is not modelled.",
            );
        } else if xtensa {
            report.limitation(
                "Xtensa (ESP32, ESP8266): app_main is found from ESP-IDF's main_task, the function that logs \
                 \"Returned from app_main()\" (the call between it and \"Calling app_main()\" whose callee is called \
                 there only). The startup chain (call_start_cpu0, start_cpu0, the scheduler) creates that task through \
                 a pointer and is not followed; firmware without those log lines (the ESP8266 NONOS SDK's user_init, \
                 builds with logging off) gets no candidate, and any binary can hold those strings, so they can be \
                 planted to point elsewhere.",
            );
        } else if self.binary.raw_code_image().is_some() {
            report.limitation(
                "Raw projects: the startup heuristics model Cortex-M, A/R-profile ARM, MIPS and ESP-IDF startup only.",
            );
        }
        report.limitation("Symbol names are taken at face value; a binary can give any function the name main.");
        report.limitation(
            "Startup heuristics cover the ELF __libc_start_main first argument (x86-64, AArch64, MIPS, 32-bit ARM), the MinGW-w64 \
             CRT call before _cexit/exit, and the Mach-O LC_MAIN entry convention. Custom, obfuscated or other \
             runtimes' startup code (MSVC, Go without symbols, a hand-written _start) is not modelled.",
        );
        report.limitation(
            "A candidate marks where the program's own code likely begins; it does not show what the code does.",
        );
        Ok(report)
    }

    /// The discovered function at `address`: the bytes its blocks cover, and its block count.
    fn function_size(&self, address: u64) -> Result<Option<(u64, usize)>, ApiError> {
        let program = &self.analysis()?.program;
        Ok(program
            .function_at(address)
            .map(|function| (function.blocks.iter().map(|block| block.end - block.start).sum(), function.blocks.len())))
    }

    /// The first address where the function at `address` falls through into bytes that do not decode, which ends
    /// its body early.
    fn undecodable_end(&self, address: u64) -> Result<Option<u64>, ApiError> {
        let program = &self.analysis()?.program;
        let Some(function) = program.function_at(address) else { return Ok(None) };
        let window = 1 + usize::from(self.binary.arch.delay_slots());
        for block in &function.blocks {
            if function.blocks.iter().any(|other| other.start == block.end) || program.function_at(block.end).is_some()
            {
                continue;
            }
            // The block again, and the instruction after it, decoded in the block's instruction-set mode. A block
            // that ends in a branch, or a call that never returns (with its delay slot), does not fall through.
            let Ok(lines) = self.decode_lines(block.start, block.end.saturating_add(16), usize::MAX, None) else {
                continue;
            };
            let Some(index) = lines.iter().position(|line| line.address >= block.end) else { continue };
            let falls_through = lines[index.saturating_sub(window)..index]
                .iter()
                .all(|line| line.decode_gate.is_none() && line.flow == Flow::Next);
            if falls_through && lines[index].address == block.end && lines[index].flow == Flow::Invalid {
                return Ok(Some(block.end));
            }
        }
        Ok(None)
    }

    fn symbol_candidates(&self) -> Vec<Candidate> {
        let binary = &self.binary;
        let mut candidates = Vec::new();
        for name in ENTRY_SYMBOLS {
            let symbol = binary.symbols.iter().find(|symbol| symbol.name == name).map(|symbol| symbol.address);
            let export = binary.exports.iter().find(|export| export.name == name).map(|export| export.address);
            let Some(address) = symbol.or(export).filter(|&address| binary.is_code(address)) else { continue };
            candidates.push(Candidate {
                address,
                confidence: Confidence::High,
                source: if symbol.is_some() { "list_functions" } else { "list_exports" },
                observation: format!("the binary names this function `{name}`"),
                evidence: vec![format!(
                    "{} `{name}` at {address:#x}",
                    if symbol.is_some() { "symbol" } else { "export" }
                )],
            });
        }
        candidates
    }

    /// A MIPS boot ROM's reset code sets up the stack and caches, then jumps to its C entry (`la $t0, f; jr $t0`,
    /// out of the uncached kseg1 into kseg0, or `j f`): the first unconditional jump out of the reset code.
    fn mips_reset_candidate(&self) -> Result<Option<Candidate>, ApiError> {
        let Some(entry) = self.binary.entry else { return Ok(None) };
        let kseg1 = |address: u64| (0xa000_0000..0xc000_0000).contains(&address);
        let kseg0 = |address: u64| (0x8000_0000..0xa000_0000).contains(&address);
        let mut at = entry;
        let mut stack_set = false;
        let mut trail = vec![format!("reset code (the entry) at {entry:#x}")];
        // `b reset; nop` at the vector jumps over the exception vectors to the reset code itself: a jump taken
        // before the stack is set, staying in the same segment, is followed rather than taken for the C entry.
        for _ in 0..=STUB_DEPTH {
            let mut lines = self.disassemble(Some(&format!("{at:#x}")), STUB_INSTRUCTIONS)?;
            delay_slots_first(&mut lines, self.binary.arch);
            let mut follow = None;
            for line in lines {
                if destination(&line.text) == Some("$sp") {
                    stack_set = true;
                }
                match line.flow {
                    // A backward jump is a loop in the reset code.
                    Flow::Jump(target) if target <= line.address || !self.binary.is_code(target) => break,
                    Flow::Jump(target) if stack_set || (kseg1(line.address) && kseg0(target)) => {
                        trail.push(format!("{} -> {target:#x}", describe(&line)));
                        let discovered = self.function_containing(target)? == Some(target);
                        return Ok(Some(Candidate {
                            address: target,
                            confidence: if discovered { Confidence::Medium } else { Confidence::Low },
                            source: "disassemble",
                            observation: "the reset code's first jump out of it after setting the stack (or into \
                                          cached kseg0): a boot ROM's C entry (heuristic)"
                                .to_owned(),
                            evidence: trail,
                        }));
                    }
                    Flow::Jump(target) => {
                        trail.push(format!("{} -> {target:#x} (followed: the stack is not set yet)", describe(&line)));
                        follow = Some(target);
                        break;
                    }
                    Flow::Return | Flow::Halt | Flow::Invalid | Flow::IndirectJump => break,
                    _ => {}
                }
            }
            match follow {
                Some(target) => at = target,
                None => break,
            }
        }
        Ok(None)
    }

    /// musl's MIPS `_start`, which calls `_start_c` through a word after its `bal` ([`Binary::musl_mips_start_c`]).
    fn musl_mips_start_c(&self, entry: u64) -> Option<u64> {
        self.binary.musl_mips_start_c().filter(|_| self.binary.entry == Some(entry))
    }

    /// The address a GOT entry holds in the file, when the entry is not filled by the dynamic linker.
    fn got_value(&self, slot: u64) -> Option<u64> {
        let width = self.binary.arch.default_pointer_size()?;
        self.binary.target().got?.value(slot, width)
    }

    /// Names a startup stub's call target: by symbol, import or stub name, or else by library signature (matched
    /// once, on first need, since that hashes every function), with the database that named it.
    fn transfer_name(
        &self,
        target: u64,
        signatures: &OnceCell<HashMap<u64, SignatureMatch>>,
    ) -> Option<(String, Option<String>)> {
        self.name_at(target).map(|name| (name, None)).or_else(|| {
            let found = signatures.get_or_init(|| self.signature_names()).get(&target)?;
            Some((found.name.clone(), Some(found.origin())))
        })
    }

    fn signature_names(&self) -> HashMap<u64, SignatureMatch> {
        self.apply_signatures_default(None, false)
            .map(|found| found.matches.into_iter().map(|found| (found.address, found)).collect())
            .unwrap_or_default()
    }

    /// Walks the startup stubs from the entry point, tracking the code address last loaded into the first-argument
    /// register, until a call to `__libc_start_main` (whose first argument is main by the C runtime ABI) or another
    /// transfer that ends the stub.
    fn libc_start_candidate(&self, registers: &[&str]) -> Result<Option<Candidate>, ApiError> {
        let Some(mut at) = self.binary.entry else { return Ok(None) };
        let signatures = OnceCell::new();
        let mut loaded: Option<(u64, String)> = None;
        let mut trail = Vec::new();
        if let Some(start_c) = self.musl_mips_start_c(at) {
            trail.push(format!(
                "{at:#x}: musl's MIPS `_start` calls {start_c:#x} (`_start_c`) through a `.gpword` after its `bal`"
            ));
            at = start_c;
        }
        for _ in 0..STUB_DEPTH {
            let mut follow = None;
            let mut lines = self.disassemble(Some(&format!("{at:#x}")), STUB_INSTRUCTIONS)?;
            // A MIPS delay slot runs before its branch takes effect, and often sets the call's first argument
            // (`jal __libc_start_main; move $a0, $at`): read it first.
            delay_slots_first(&mut lines, self.binary.arch);
            for line in lines {
                if destination(&line.text).is_some_and(|register| registers.contains(&register)) {
                    // A load's own address is data; the value it loads (`ldr r0, =main`) may be main, as may the
                    // GOT entry it reads (MIPS `lw $a0, %got(main)($gp)`).
                    let formed = line.data_ref.filter(|_| !line.accesses);
                    let from_got = line.data_ref.filter(|_| line.accesses).and_then(|slot| self.got_value(slot));
                    // An ARM literal-pool load (`ldr r0, [pc, #n]`) reads the word after the stub.
                    let from_pool = line
                        .data_ref
                        .filter(|_| line.accesses && self.binary.arch == Arch::Arm)
                        .and_then(|slot| self.binary.read_pointer(slot, 4));
                    let value = formed
                        .or(line.immediate)
                        .or(from_got)
                        .or(from_pool)
                        .filter(|&value| self.binary.is_code(value));
                    // A MIPS16e or Thumb function pointer carries the ISA bit; the function starts at the even address.
                    let interworking = self.binary.mips16() || self.binary.arch == Arch::Arm;
                    let value = value.map(|value| if interworking { value & !1 } else { value });
                    loaded = value.map(|value| (value, describe(&line)));
                    continue;
                }
                let (target, direct) = match line.flow {
                    Flow::Call(target) | Flow::Jump(target) => (Some(target), true),
                    Flow::IndirectCall | Flow::IndirectJump => (line.data_ref, false),
                    Flow::Return | Flow::Halt | Flow::Invalid => break,
                    Flow::Next | Flow::ConditionalJump(_) => continue,
                };
                let Some(target) = target else { break };
                let name = self.transfer_name(target, &signatures);
                if let Some((name, signature)) = name.as_ref().filter(|(name, _)| is_libc_start_main(name)) {
                    let Some((value, load)) = loaded else { return Ok(None) };
                    let by_signature = signature.is_some();
                    let how = match signature {
                        Some(origin) => format!("named by a signature in {origin}"),
                        None => "named by the binary".to_owned(),
                    };
                    trail.extend([load, format!("{} -> `{name}` ({how})", describe(&line))]);
                    return Ok(Some(Candidate {
                        address: value,
                        confidence: if by_signature { Confidence::Low } else { Confidence::Medium },
                        source: "disassemble",
                        observation: format!(
                            "passed as the first argument to `{name}` in the startup code; by the C runtime ABI \
                             that argument is main (heuristic)"
                        ),
                        evidence: trail,
                    }));
                }
                if !direct {
                    break;
                }
                match (&loaded, &name) {
                    (Some((value, load)), None) => {
                        trail.extend([load.clone(), format!("{} -> unnamed {target:#x}", describe(&line))]);
                        return Ok(Some(Candidate {
                            address: *value,
                            confidence: Confidence::Low,
                            source: "disassemble",
                            observation: "passed as the first argument to an unnamed function that ends the startup \
                                          stub; this matches a stripped __libc_start_main call (heuristic)"
                                .to_owned(),
                            evidence: trail,
                        }));
                    }
                    (None, _) => {
                        trail.push(format!("{} (followed)", describe(&line)));
                        follow = Some(target);
                        break;
                    }
                    (Some(_), Some(_)) => break,
                }
            }
            match follow {
                Some(target) => at = target,
                None => break,
            }
        }
        Ok(None)
    }

    /// The MinGW-w64 CRT calls main and then hands its return value to `_cexit`/`exit`: the nearest internal
    /// call before such a call, in the functions the entry point reaches, is proposed.
    fn mingw_candidates(&self) -> Result<Vec<Candidate>, ApiError> {
        let Some(entry) = self.binary.entry else { return Ok(Vec::new()) };
        let imports: BTreeSet<String> =
            self.binary.imports.iter().map(|import| names::import_stem(&import.name)).collect();
        let internal = |target: u64| {
            self.binary.is_code(target)
                && self.name_at(target).is_none_or(|name| !imports.contains(&names::import_stem(&name)))
                && self.binary.import_slot(target).is_none()
        };
        let mut queue = vec![entry];
        let mut seen = BTreeSet::new();
        let mut candidates = Vec::new();
        while let Some(function) = queue.pop() {
            if !seen.insert(function) || seen.len() > CRT_FUNCTIONS {
                continue;
            }
            let Ok(listing) = self.function_listing(function) else { continue };
            let mut lines: Vec<DisassemblyLine> = listing.blocks.into_iter().flatten().collect();
            lines.sort_by_key(|line| line.address);
            for (index, line) in lines.iter().enumerate() {
                let target = match line.flow {
                    Flow::Call(target) => Some(target),
                    Flow::IndirectCall => line.data_ref,
                    _ => None,
                };
                let exit = target
                    .and_then(|target| self.name_at(target))
                    .filter(|name| EXIT_NAMES.iter().any(|pattern| api_matches(pattern, name)));
                if let Some(exit) = exit {
                    let start = index.saturating_sub(EXIT_LOOKBACK);
                    let call = (start..index).rev().find_map(|at| match lines[at].flow {
                        Flow::Call(callee)
                            if callee != listing.address
                                && internal(callee)
                                && main_arguments_loaded(&lines[at.saturating_sub(3)..at]) =>
                        {
                            Some((at, callee))
                        }
                        _ => None,
                    });
                    if let Some((at, callee)) = call {
                        let mut evidence: Vec<String> = lines[at.saturating_sub(3)..=at].iter().map(describe).collect();
                        evidence.push(describe(line));
                        candidates.push(Candidate {
                            address: callee,
                            confidence: Confidence::Low,
                            source: "function_graph",
                            observation: format!(
                                "called with three loaded arguments (argc, argv, envp shape) shortly before the CRT's \
                                 `{exit}` call in startup function {}; MinGW-w64 calls main there and exits with its \
                                 result (heuristic)",
                                self.function_name(listing.address)
                            ),
                            evidence,
                        });
                    }
                }
                if let Flow::Call(target) | Flow::Jump(target) = line.flow
                    && internal(target)
                    && self.function_containing(target)? == Some(target)
                {
                    queue.insert(0, target);
                }
            }
        }
        Ok(candidates)
    }

    /// With `LC_MAIN`, which modern Apple toolchains emit, a Mach-O executable's entry point is main itself.
    fn macho_entry_candidate(&self) -> Option<Candidate> {
        let Details::MachO(details) = &self.binary.details else { return None };
        let entry = self.binary.entry.filter(|&entry| details.file_type == "execute" && self.binary.is_code(entry))?;
        Some(Candidate {
            address: entry,
            confidence: Confidence::Medium,
            source: "binary_info",
            observation: "entry point of a Mach-O executable: with LC_MAIN this is main itself (heuristic: the \
                          loader does not record whether LC_MAIN or the legacy LC_UNIXTHREAD supplied it)"
                .to_owned(),
            evidence: vec![format!("Mach-O file type execute, entry {entry:#x}")],
        })
    }

    /// The candidate's callees, imports and strings, from its outgoing references.
    fn profile(&self, report: &mut WorkflowReport, address: u64, limits: ReportLimits) -> Result<(), ApiError> {
        let references = match self.xrefs(XrefQuery::From(address), None, Some(PROFILE_REFERENCES)) {
            Ok(references) => references,
            Err(error) => {
                report.limitation(format!("The candidate's references are unavailable: {error}"));
                return Ok(());
            }
        };
        let strings: HashMap<u64, &str> =
            self.scanned_strings().iter().map(|found| (found.address, found.text.as_str())).collect();
        let analysis = self.analysis().ok();
        let mut calls = Section::new("Candidate calls", limits);
        let mut texts = Section::new("Candidate strings", limits);
        let mut called = BTreeSet::new();
        for reference in &references.items {
            if let Some(text) = strings.get(&reference.to) {
                texts.push(
                    Finding::new("xrefs", Confidence::High, format!("references string {}", quote(text)))
                        .at(reference.from)
                        .evidence([format!("{:#x} -> {:#x}", reference.from, reference.to)]),
                );
                continue;
            }
            if reference.kind != rampage_analysis::discover::XrefKind::Call || !called.insert(reference.to) {
                continue;
            }
            let name = reference.to_name.clone().unwrap_or_else(|| self.function_name(reference.to));
            let import = self.binary.import_slot(reference.to).is_some()
                || name.ends_with("@plt")
                || self.binary.imports.iter().any(|import| import.name == name);
            let kind = if import { "import" } else { "function" };
            let mut finding = Finding::new("xrefs", Confidence::High, format!("calls {kind} `{name}`"))
                .at(reference.from)
                .evidence([format!("call at {:#x} -> {:#x}", reference.from, reference.to)]);
            // What the callee sets up: the strings it and its own callees reference, devices and paths first.
            if let Some(analysis) = analysis.filter(|_| !import) {
                let reached = self.reached_strings(analysis, reference.to, STARTUP_DEPTH);
                if reached.total > 0 {
                    finding.observation.push_str(&format!(
                        "; it and its callees reference {} string{}",
                        reached.total,
                        if reached.total == 1 { "" } else { "s" }
                    ));
                    finding = finding.evidence(self.reached_evidence(reference.to, &reached));
                }
            }
            calls.push(finding);
        }
        if references.total > references.items.len() {
            report.limitation(format!(
                "Only the first {} of the candidate's {} references were profiled.",
                references.items.len(),
                references.total
            ));
        }
        report.summary.push(format!(
            "The candidate makes {} distinct calls and references {} strings.",
            calls.total, texts.total
        ));
        report.sections.push(calls);
        report.sections.push(texts);
        Ok(())
    }

    /// The static initializers section: each initializer the loader runs before main, in run order, with the
    /// strings it and its callees reference. Initializers that reference none are counted, not listed.
    fn initializers(&self, report: &mut WorkflowReport, limits: ReportLimits) {
        let (initializers, cut) = self.static_initializers();
        if initializers.is_empty() {
            return;
        }
        let analysis = match self.analysis() {
            Ok(analysis) => analysis,
            Err(error) => {
                report.limitation(format!("The static initializers' references are unavailable: {error}"));
                return;
            }
        };
        let mut section = Section::new("Static initializers", limits);
        let (mut silent, mut unanalyzed) = (0, 0);
        let mut listed = Vec::new();
        for (position, initializer) in initializers.iter().enumerate() {
            if analysis.program.function_at(initializer.address).is_none() {
                unanalyzed += 1;
                continue;
            }
            let reached = self.reached_strings(analysis, initializer.address, STARTUP_DEPTH);
            if reached.total == 0 {
                silent += 1;
                continue;
            }
            listed.push((
                reached.notable == 0,
                Finding::new(
                    "xrefs",
                    Confidence::High,
                    format!(
                        "{} entry {} (run {position}) runs `{}`; it and its callees reference {} string{}",
                        initializer.table,
                        initializer.index,
                        self.function_name(initializer.address),
                        reached.total,
                        if reached.total == 1 { "" } else { "s" }
                    ),
                )
                .at(initializer.address)
                .evidence(self.reached_evidence(initializer.address, &reached)),
            ));
        }
        // A large C++ program runs hundreds of initializers; those naming devices, paths or URLs come first (each
        // keeps its run position).
        listed.sort_by_key(|(plain, _)| *plain);
        let notable = listed.iter().filter(|(plain, _)| !plain).count();
        let referencing = listed.len();
        section.extend(listed.into_iter().map(|(_, finding)| finding));
        // The tables in run order.
        let mut tables: Vec<&str> = Vec::new();
        for initializer in &initializers {
            if !tables.contains(&initializer.table) {
                tables.push(initializer.table);
            }
        }
        let mut listing = match (referencing, notable) {
            (0, _) => "none references a string".to_owned(),
            (_, 0) => format!("{referencing} reference strings (listed), {silent} none"),
            _ => format!(
                "{referencing} reference strings (listed; the {notable} naming device nodes, paths or URLs first), \
                 {silent} none"
            ),
        };
        if unanalyzed > 0 {
            listing.push_str(&format!("; {unanalyzed} start no discovered function and were not analysed"));
        }
        // Eleventh field run: an empty section read as missing data; say in it why nothing is listed.
        if referencing == 0 {
            section.push(Finding::new(
                "xrefs",
                Confidence::High,
                format!(
                    "none of the {} initializer{} references a string: {silent} reference none (they and their \
                     direct callees), {unanalyzed} start no discovered function (disassemble or \
                     decompile one at its address to read it)",
                    initializers.len(),
                    if initializers.len() == 1 { "" } else { "s" },
                ),
            ));
        }
        report.summary.push(format!(
            "{} static initializer{} ({}) run before main in this order; {listing}.",
            initializers.len(),
            if initializers.len() == 1 { "" } else { "s" },
            tables.join(", "),
        ));
        if cut > 0 {
            report.limitation(format!("{cut} initializer table entries past the first 4096 of a table were not read."));
        }
        report.sections.push(section);
    }

    fn preview(&self, address: u64, limits: ReportLimits) -> Section {
        let mut section = Section::new("Decompilation preview", limits);
        match self.decompile(address) {
            Ok(decompilation) => {
                let code = crate::unreachable_blocks::collapse_code(&decompilation.code);
                let lines: Vec<&str> = code.lines().collect();
                section.excerpt = Some(Excerpt {
                    source: "decompile",
                    text: lines.iter().take(PREVIEW_LINES).copied().collect::<Vec<_>>().join("\n"),
                    truncated: lines.len() > PREVIEW_LINES,
                });
            }
            Err(error) => section.push(Finding::new(
                "decompile",
                Confidence::High,
                format!("decompilation failed (the rest of the report stands): {error}"),
            )),
        }
        section
    }
}

/// Folds candidates for one address into the most confident one, recording the others as corroboration, and
/// orders the result by confidence, keeping the proposal order (`ENTRY_SYMBOLS` order first) among equals.
fn merge(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut merged: Vec<Candidate> = Vec::new();
    for candidate in candidates {
        match merged.iter_mut().find(|existing| existing.address == candidate.address) {
            Some(existing) => {
                let note = format!("corroborated by {}: {}", candidate.source, candidate.observation);
                if candidate.confidence > existing.confidence {
                    let mut replacement = candidate;
                    replacement.evidence.push(format!("corroborated by {}: {}", existing.source, existing.observation));
                    *existing = replacement;
                } else {
                    existing.evidence.push(note);
                }
            }
            None => merged.push(candidate),
        }
    }
    merged.sort_by_key(|candidate| std::cmp::Reverse(candidate.confidence));
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(address: u64, confidence: Confidence, observation: &str) -> Candidate {
        Candidate { address, confidence, source: "test", observation: observation.to_owned(), evidence: Vec::new() }
    }

    #[test]
    fn merge_keeps_proposal_order_among_equal_confidence() {
        let merged = merge(vec![
            candidate(0x2000, Confidence::High, "main.main"),
            candidate(0x1000, Confidence::High, "main"),
            candidate(0x500, Confidence::Low, "heuristic"),
            candidate(0x1000, Confidence::Medium, "startup"),
        ]);
        let order: Vec<u64> = merged.iter().map(|candidate| candidate.address).collect();
        assert_eq!(order, [0x2000, 0x1000, 0x500]);
        assert!(merged[1].evidence[0].contains("corroborated by test: startup"));
    }
}
