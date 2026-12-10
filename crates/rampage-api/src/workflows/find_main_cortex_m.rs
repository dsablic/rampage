//! `find_main` on a Raw Cortex-M project: the reset handler is followed, through scatter-load's jump into copied
//! code and a trampoline that loads the next code address, to the first call that never returns or the code that
//! starts the scheduler. Every candidate is a heuristic with the instructions it rests on.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use rampage_arch::Flow;

use super::Confidence;
use super::find_main::Candidate;
use crate::{ApiError, DisassemblyLine, Project};

/// SCB Interrupt Control and State Register: writing PENDSVSET (bit 28) pends PendSV, how RTOSes switch tasks.
const SCB_ICSR: u64 = 0xe000_ed04;
/// Calls followed below a candidate when judging whether it returns.
const NEVER_RETURNS_DEPTH: usize = 2;
/// Instructions a function that ends spinning may have to count as a fault or error trap.
const TRAP_INSTRUCTIONS: usize = 8;

/// How a function never comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// It starts the scheduler itself.
    Scheduler,
    /// A few instructions, then it spins: a fault or error trap.
    Trap,
    /// It loops forever, or calls something that does.
    Loops,
}

/// Instructions a trampoline (code that only loads the next address and jumps there) may have.
const TRAMPOLINE_INSTRUCTIONS: usize = 16;
/// Words read from a candidate init table, and init routines listed as starting points.
const INIT_TABLE_WORDS: u64 = 64;
const INIT_ROUTINES_LISTED: usize = 3;
/// Starting points listed in binary_info.
const MAX_STARTING_POINTS: usize = 8;
/// Instructions listed while following the startup code, all functions together.
const MAX_WALK_INSTRUCTIONS: usize = 50_000;

/// One follow of the startup code: function listings and verdicts computed once each, within an instruction budget.
pub(crate) struct Walk {
    lines: HashMap<u64, Rc<Vec<DisassemblyLine>>>,
    verdicts: HashMap<(u64, usize), Option<(String, Ends)>>,
    remaining: usize,
    exhausted: bool,
}

impl Walk {
    pub(crate) fn new() -> Self {
        Self::with_budget(MAX_WALK_INSTRUCTIONS)
    }

    fn with_budget(remaining: usize) -> Self {
        Self { lines: HashMap::new(), verdicts: HashMap::new(), remaining, exhausted: false }
    }

    /// Why the follow stopped early, when its instruction budget ran out.
    pub(crate) fn limitation(&self) -> Option<String> {
        self.exhausted.then(|| {
            format!(
                "The follow of the Cortex-M startup code listed its budget of {MAX_WALK_INSTRUCTIONS} instructions and \
                 stopped; functions past that were not judged."
            )
        })
    }
}

/// Adds `reason` to the starting point at `address`, or a new point when there is room.
pub(crate) fn add_starting_point(
    project: &Project,
    points: &mut Vec<crate::rows::StartingPoint>,
    address: u64,
    reason: String,
) {
    if let Some(point) = points.iter_mut().find(|point| point.address == address) {
        if !point.reasons.contains(&reason) {
            point.reasons.push(reason);
        }
    } else if points.len() < MAX_STARTING_POINTS {
        points.push(crate::rows::StartingPoint {
            address,
            name: project.function_name(address),
            reasons: vec![reason],
        });
    }
}

fn describe(line: &DisassemblyLine) -> String {
    format!("{:#x}: {}", line.address, line.text)
}

impl Project {
    /// A function's instructions in address order, listed once per walk; none when it has no listing or the walk's
    /// budget is spent.
    fn ordered_lines(&self, walk: &mut Walk, function: u64) -> Rc<Vec<DisassemblyLine>> {
        if let Some(lines) = walk.lines.get(&function) {
            return Rc::clone(lines);
        }
        let lines = if walk.remaining == 0 {
            walk.exhausted = true;
            Vec::new()
        } else {
            let listing = self.function_listing_for_frame(function);
            let mut lines: Vec<DisassemblyLine> =
                listing.map(|listing| listing.blocks.into_iter().flatten().collect()).unwrap_or_default();
            lines.sort_by_key(|line| line.address);
            lines.dedup_by_key(|line| line.address);
            if lines.len() > walk.remaining {
                walk.exhausted = true;
                lines.truncate(walk.remaining);
            }
            walk.remaining -= lines.len();
            lines
        };
        let lines = Rc::new(lines);
        walk.lines.insert(function, Rc::clone(&lines));
        lines
    }

    /// Why the function at `function` never comes back to its caller, read along its instructions in address
    /// order: a scheduler start (`svc`, or PendSV pended through ICSR), an infinite loop, or a call to a function that
    /// never returns, `depth` calls deep, before any return. None when a return comes first or nothing shows it. A
    /// function of a few instructions that ends spinning (`b .`) is a fault or error trap, which code calls on a
    /// failure path; a call to one says nothing about the caller.
    fn never_returns(&self, walk: &mut Walk, function: u64, depth: usize) -> Result<Option<(String, Ends)>, ApiError> {
        if let Some(verdict) = walk.verdicts.get(&(function, depth)) {
            return Ok(verdict.clone());
        }
        let verdict = self.judge_return(walk, function, depth)?;
        walk.verdicts.insert((function, depth), verdict.clone());
        Ok(verdict)
    }

    fn judge_return(&self, walk: &mut Walk, function: u64, depth: usize) -> Result<Option<(String, Ends)>, ApiError> {
        if self.analysis()?.program.noreturn.binary_search(&function).is_ok() {
            return Ok(Some((format!("discovery found that {function:#x} never returns"), Ends::Loops)));
        }
        let lines = self.ordered_lines(walk, function);
        let mut backward = None;
        for line in lines.iter() {
            if line.text.starts_with("svc") {
                let reason = format!("{} hands control to the scheduler (supervisor call)", describe(line));
                return Ok(Some((reason, Ends::Scheduler)));
            }
            if line.data_ref == Some(SCB_ICSR) && line.accesses && line.text.starts_with("str") {
                let reason = format!("{} writes ICSR, which pends PendSV (a context switch)", describe(line));
                return Ok(Some((reason, Ends::Scheduler)));
            }
            match line.flow {
                Flow::Return => return Ok(None),
                Flow::Jump(target) if target == line.address => {
                    let trap = lines.len() <= TRAP_INSTRUCTIONS;
                    let (what, ends) = if trap {
                        ("spins: a fault or error trap", Ends::Trap)
                    } else {
                        ("is an infinite loop", Ends::Loops)
                    };
                    return Ok(Some((format!("{} {what}", describe(line)), ends)));
                }
                Flow::Jump(target) if self.function_containing(target)? == Some(function) => {
                    if target < line.address && backward.is_none() {
                        backward = Some(describe(line));
                    }
                }
                Flow::Call(target) | Flow::Jump(target) if depth > 0 && target != function => {
                    if let Some((reason, ends)) = self.never_returns(walk, target, depth - 1)?
                        && ends != Ends::Trap
                    {
                        let how = if matches!(line.flow, Flow::Call(_)) { "calls" } else { "jumps to" };
                        return Ok(Some((
                            format!("{} {how} {target:#x}, where {reason}", describe(line)),
                            Ends::Loops,
                        )));
                    }
                    if matches!(line.flow, Flow::Jump(_)) {
                        return Ok(None);
                    }
                }
                _ => {}
            }
        }
        // No instruction returns, and an unconditional branch goes back: a loop that runs forever.
        Ok(backward
            .map(|line| (format!("no instruction of {function:#x} returns, and {line} loops back"), Ends::Loops)))
    }

    /// The function a trampoline at `function` jumps to: a short run without calls that ends in a register jump
    /// after loading a Thumb code address (`ldr r0, =target; bx r0`), with the instruction that loads it.
    fn trampoline_target(&self, walk: &mut Walk, function: u64) -> Result<Option<(u64, String)>, ApiError> {
        let lines = self.ordered_lines(walk, function);
        if lines.len() > TRAMPOLINE_INSTRUCTIONS
            || lines.iter().any(|line| matches!(line.flow, Flow::Call(_) | Flow::IndirectCall))
            || !lines.last().is_some_and(|line| line.flow == Flow::IndirectJump)
        {
            return Ok(None);
        }
        for line in lines.iter().rev() {
            let Some(value) = line.immediate.filter(|value| value & 1 == 1) else { continue };
            let target = value & !1;
            if target != function && self.function_containing(target)? == Some(target) {
                return Ok(Some((target, describe(line))));
            }
        }
        Ok(None)
    }

    /// The table of init routines the startup function `function` walks: a run of at least two Thumb code pointers,
    /// ended by zero, at an address the function loads or one word of a record there points at.
    fn init_table(&self, walk: &mut Walk, function: u64) -> Result<Option<(u64, Vec<u64>)>, ApiError> {
        let word = |address: u64| {
            self.binary.read(address, 4).map(|bytes| u64::from(u32::from_le_bytes(bytes.try_into().expect("word"))))
        };
        let run = |address: u64| -> Vec<u64> {
            let mut targets = Vec::new();
            for index in 0..INIT_TABLE_WORDS {
                match word(address + 4 * index) {
                    Some(value) if value & 1 == 1 && self.binary.is_code(value & !1) => targets.push(value & !1),
                    _ => break,
                }
            }
            targets
        };
        let mut best: Option<(u64, Vec<u64>)> = None;
        for line in self.ordered_lines(walk, function).iter() {
            let Some(value) = line.immediate.or(line.data_ref.filter(|_| !line.accesses)) else { continue };
            if value & 3 != 0 || self.binary.read(value, 4).is_none() {
                continue;
            }
            let mut tables = vec![value];
            tables.extend((0..8).filter_map(|index| word(value + 4 * index)).filter(|pointer| pointer & 3 == 0));
            for table in tables {
                let targets = run(table);
                if targets.len() >= 2 && best.as_ref().is_none_or(|(_, best)| targets.len() > best.len()) {
                    best = Some((table, targets));
                }
            }
        }
        Ok(best)
    }

    /// The functions worth reading first in a Raw Cortex-M image, each with why: the reset handler, the function
    /// scatter-load jumps into and a trampoline's target, find_main's candidate and the largest init routines.
    pub(crate) fn cortex_m_starting_points(&self) -> Result<Vec<crate::rows::StartingPoint>, ApiError> {
        let walk = &mut Walk::new();
        let mut points = Vec::new();
        let Some(entry) = self.binary.entry else { return Ok(points) };
        let Some(raw) = self.binary.raw_code_image() else { return Ok(points) };
        add_starting_point(self, &mut points, entry, "the reset handler (the entry)".to_owned());
        let mut startup = entry;
        if let Some(scatter) = raw.scatter_load()
            && let Some(target) = scatter.continues_at
            && let Some(function) = self.function_containing(target)?
        {
            let reason = if function == target {
                "scatter-load's jump from the reset code into copied code lands here".to_owned()
            } else {
                format!("holds {target:#x}, where scatter-load's jump from the reset code into copied code lands")
            };
            add_starting_point(self, &mut points, function, reason);
            startup = function;
            if let Some((next, load)) = self.trampoline_target(walk, function)? {
                add_starting_point(self, &mut points, next, format!("the copied code jumps here: {load}"));
                startup = next;
            }
        }
        for candidate in self.cortex_m_candidates(walk)? {
            let reason = format!("find_main ({} confidence): {}", candidate.confidence.as_str(), candidate.observation);
            add_starting_point(self, &mut points, candidate.address, reason);
        }
        if let Some((table, targets)) = self.init_table(walk, startup)? {
            let analysis = self.analysis()?;
            let size =
                |address: u64| analysis.program.function_at(address).map_or(0, |function| function.end() - address);
            let mut seen = BTreeSet::new();
            let mut ranked: Vec<u64> = targets.iter().copied().filter(|&address| seen.insert(address)).collect();
            ranked.sort_by_key(|&address| std::cmp::Reverse(size(address)));
            for address in ranked.into_iter().take(INIT_ROUTINES_LISTED) {
                let size = match size(address) {
                    0 => "not a discovered function start".to_owned(),
                    bytes => format!("{bytes} bytes"),
                };
                let reason = format!(
                    "one of the {} init routines the startup calls through the table at {table:#x}, {size}",
                    targets.len()
                );
                add_starting_point(self, &mut points, address, reason);
            }
        }
        Ok(points)
    }

    /// Candidates for the program's own entry logic in a Raw Cortex-M image, from its reset handler.
    pub(super) fn cortex_m_candidates(&self, walk: &mut Walk) -> Result<Vec<Candidate>, ApiError> {
        let Some(entry) = self.binary.entry else { return Ok(Vec::new()) };
        let Some(raw) = self.binary.raw_code_image() else { return Ok(Vec::new()) };
        let mut trail = vec![format!("reset handler (the entry) at {entry:#x}")];
        let mut init = Vec::new();
        let mut current = entry;
        let mut jumped = false;
        if let Some(scatter) = raw.scatter_load() {
            if !scatter.copies.is_empty() {
                init.push(format!(
                    "the reset code copies or zeroes {} section{} (binary_info raw.scatter_load)",
                    scatter.copies.len(),
                    if scatter.copies.len() == 1 { "" } else { "s" }
                ));
            }
            if let Some(target) = scatter.continues_at
                && let Some(function) = self.function_containing(target)?
            {
                trail.push(format!(
                    "scatter-load follows the reset code into copied code at {target:#x} (function {function:#x})"
                ));
                current = function;
                jumped = true;
            }
        }
        if jumped && let Some((target, load)) = self.trampoline_target(walk, current)? {
            trail.push(format!("{current:#x} only loads the next code address and jumps there: {load}"));
            current = target;
        }
        let lines = self.ordered_lines(walk, current);
        for (index, line) in lines.iter().enumerate() {
            // An indirect call inside a loop: the walk over a table of init routines (constructors, init hooks).
            if line.flow == Flow::IndirectCall
                && lines[index..].iter().any(|later| match later.flow {
                    Flow::Jump(target) | Flow::ConditionalJump(target) => target <= line.address,
                    _ => false,
                })
            {
                let walk = format!("{} calls through a table in a loop (init routines)", describe(line));
                if !init.contains(&walk) {
                    init.push(walk);
                }
            }
            let Flow::Call(target) = line.flow else { continue };
            let Some((reason, ends)) = self.never_returns(walk, target, NEVER_RETURNS_DEPTH)? else { continue };
            if ends == Ends::Trap {
                continue;
            }
            let scheduler = ends == Ends::Scheduler;
            let mut evidence = trail.clone();
            evidence.extend(init.iter().cloned());
            evidence.push(format!("{} -> {target:#x}, which never returns: {reason}", describe(line)));
            let after_init = !init.is_empty();
            // A callee that itself starts the scheduler is the RTOS's start routine; the code calling it after the
            // init is the program's main, when the startup reached that code by a jump rather than a call.
            if scheduler && jumped {
                return Ok(vec![Candidate {
                    address: current,
                    confidence: if after_init { Confidence::Medium } else { Confidence::Low },
                    source: "disassemble",
                    observation: "the code the startup jumps into calls a routine that starts the scheduler; the \
                                  function that runs the init and then starts the RTOS is firmware main (heuristic)"
                        .to_owned(),
                    evidence,
                }]);
            }
            return Ok(vec![Candidate {
                address: target,
                confidence: if after_init && !scheduler { Confidence::Medium } else { Confidence::Low },
                source: "disassemble",
                observation: format!(
                    "the first call from the startup code that never returns{}; firmware main loops and RTOS starts \
                     look so (heuristic)",
                    if after_init { ", after the C runtime init" } else { "" }
                ),
                evidence,
            }]);
        }
        if jumped {
            let mut evidence = trail.clone();
            evidence.extend(init.iter().cloned());
            let (confidence, observation) = match self.never_returns(walk, current, NEVER_RETURNS_DEPTH)? {
                Some((reason, ends)) if ends != Ends::Trap => {
                    evidence.push(reason);
                    (
                        Confidence::Medium,
                        "the code the startup jumps into after copying it never returns (it runs the init and starts \
                         the scheduler or loops); firmware main looks so (heuristic)",
                    )
                }
                _ => (
                    Confidence::Low,
                    "the code the startup jumps into after copying it; nothing shows that it never returns \
                     (heuristic)",
                ),
            };
            return Ok(vec![Candidate {
                address: current,
                confidence,
                source: "binary_info",
                observation: observation.to_owned(),
                evidence,
            }]);
        }
        Ok(Vec::new())
    }

    /// Candidates for the program's own entry logic in a Raw A/R-profile image (`ARM:LE:32:v7`, `ARM:LE:32:v8T`),
    /// from its entry: bare-metal startup sets up the system (coprocessor registers, modes, stacks, BSS), calls the
    /// init or main, often with arguments, and parks in an endless loop should it return. The candidate is the
    /// entry's last unconditional call before that loop (or before the entry ends): at medium confidence when the
    /// loop follows it or the call never returns, else (no loop) the largest callee called once, at low confidence.
    /// Only the last call is asked whether it never returns: an earlier init whose error path calls a spinning
    /// `fatal` reads as never returning too.
    pub(super) fn cortex_a_candidates(&self, walk: &mut Walk) -> Result<Vec<Candidate>, ApiError> {
        let Some(entry) = self.binary.entry else { return Ok(Vec::new()) };
        let lines = self.ordered_lines(walk, entry);
        if lines.is_empty() {
            return Ok(Vec::new());
        }
        let mut trail = vec![format!("entry at {entry:#x}")];
        let system =
            lines.iter().filter(|line| SYSTEM_SETUP.iter().any(|prefix| line.text.starts_with(prefix))).count();
        if system > 0 {
            trail.push(format!(
                "the entry sets up the system: {system} coprocessor or mode instruction{} (mcr/mrc, msr, vmsr, cps)",
                if system == 1 { "" } else { "s" }
            ));
        }
        let parked = endless_loop(&lines);
        let before = parked.map_or(u64::MAX, |(start, _)| start);
        let calls: Vec<(usize, u64)> = lines
            .iter()
            .enumerate()
            .filter(|(index, line)| line.address < before && !conditional(&lines, *index))
            .filter_map(|(index, line)| match line.flow {
                Flow::Call(target) if target != entry => Some((index, target)),
                _ => None,
            })
            .collect();
        let call_evidence = |index: usize, target: u64| {
            let mut arguments: Vec<&str> = lines[index.saturating_sub(4)..index]
                .iter()
                .filter(|line| ARGUMENT_WRITERS.iter().any(|prefix| line.text.starts_with(prefix)))
                .filter_map(|line| line.text.split_once(' ').and_then(|(_, operands)| operands.split(',').next()))
                .map(str::trim)
                .filter(|register| ["r0", "r1", "r2", "r3"].contains(register))
                .collect();
            arguments.sort_unstable();
            arguments.dedup();
            let mut text = describe(&lines[index]);
            if !text.contains(&format!("{target:#x}")) {
                text.push_str(&format!(" -> {target:#x}"));
            }
            if !arguments.is_empty() {
                text.push_str(&format!(" after setting {} (arguments)", arguments.join(", ")));
            }
            text
        };
        let candidate = |target: u64, confidence: Confidence, observation: &str, evidence: Vec<String>| Candidate {
            address: target,
            confidence,
            source: "disassemble",
            observation: format!("{observation} (heuristic)"),
            evidence,
        };
        if let Some(&(index, target)) = calls.last() {
            let never_returns = match self.never_returns(walk, target, NEVER_RETURNS_DEPTH)? {
                Some((reason, ends)) if ends != Ends::Trap => Some(reason),
                _ => None,
            };
            // `exit(main(argc, argv))`: the final call that never returns takes the call before it's result in r0
            // (nothing writes r0 between, and the callee reads r0 first): that earlier call is main.
            if let Some(reason) = &never_returns
                && let [.., (main_index, main), _] = calls[..]
                && !lines[main_index + 1..index].iter().any(|line| line.flow != Flow::Next || writes_r0(line))
                && self.reads_r0_first(walk, target)
            {
                let mut evidence = trail;
                evidence.push(call_evidence(main_index, main));
                evidence.push(format!(
                    "then {}, which never returns ({reason}), gets its result in r0: exit(main(...))",
                    describe(&lines[index])
                ));
                return Ok(vec![candidate(
                    main,
                    Confidence::Medium,
                    "the call whose result the entry passes to its final call that never returns (an exit routine); \
                     startup calls main so",
                    evidence,
                )]);
            }
            if parked.is_some() || never_returns.is_some() {
                let mut call = call_evidence(index, target);
                if let Some(reason) = &never_returns {
                    call.push_str(&format!(", which never returns: {reason}"));
                }
                let mut evidence = trail;
                evidence.push(call);
                if let Some((_, jump)) = parked {
                    evidence.push(format!(
                        "then {} loops forever (the startup parks there if the call returns)",
                        describe(&lines[jump])
                    ));
                }
                let observation = if parked.is_some() {
                    "the entry's last call before its endless loop; bare-metal startup calls its init or main there"
                } else {
                    "the entry's last call, which never returns; a bare-metal init or main looks so"
                };
                return Ok(vec![candidate(target, Confidence::Medium, observation, evidence)]);
            }
        }
        if parked.is_none() {
            let analysis = self.analysis()?;
            let size =
                |address: u64| analysis.program.function_at(address).map_or(0, |function| function.end() - address);
            let once = calls
                .iter()
                .filter(|(_, target)| calls.iter().filter(|(_, other)| other == target).count() == 1)
                .max_by_key(|(_, target)| size(*target));
            if let Some(&(index, target)) = once.filter(|(_, target)| size(*target) > 0) {
                let mut evidence = trail;
                evidence.push(format!(
                    "{} ({} bytes, the largest callee the entry calls once)",
                    call_evidence(index, target),
                    size(target)
                ));
                return Ok(vec![candidate(
                    target,
                    Confidence::Low,
                    "the largest function the entry calls once; no endless loop or call that never returns shows \
                     where the startup ends",
                    evidence,
                )]);
            }
        }
        Ok(Vec::new())
    }

    /// Whether the function at `function` reads r0 before writing it or calling anything, in its first instructions:
    /// it takes an argument (an exit routine's status).
    fn reads_r0_first(&self, walk: &mut Walk, function: u64) -> bool {
        for line in self.ordered_lines(walk, function).iter().take(8) {
            if line.flow != Flow::Next {
                return false;
            }
            let operands = line.text.split_once(' ').map_or("", |(_, operands)| operands);
            let mut registers = operands.split(|letter: char| !letter.is_ascii_alphanumeric());
            if writes_r0(line) {
                // `add r0, r0, #1` reads it too.
                return registers.skip(1).any(|register| register == "r0");
            }
            if registers.any(|register| register == "r0") {
                return true;
            }
        }
        false
    }
}

/// Whether `line` writes r0 as its first operand.
fn writes_r0(line: &DisassemblyLine) -> bool {
    ARGUMENT_WRITERS.iter().any(|prefix| line.text.starts_with(prefix))
        && line.text.split_once(' ').and_then(|(_, operands)| operands.split(',').next()).map(str::trim) == Some("r0")
}

/// Mnemonic prefixes of the instructions that set up an A/R core: coprocessor and banked-mode registers.
const SYSTEM_SETUP: [&str; 5] = ["mcr", "mrc", "msr", "vmsr", "cps"];
/// Mnemonic prefixes of the instructions that write their first operand, so a register it names is an argument set
/// before a call (`cmp`, `tst` and stores name a register without writing it).
const ARGUMENT_WRITERS: [&str; 13] =
    ["mov", "mvn", "ldr", "adr", "add", "sub", "rsb", "orr", "and", "eor", "bic", "lsl", "lsr"];

/// Whether the call at `index` runs only on a condition: an A32 condition suffix (`blne`), or a place inside a
/// Thumb `it` block.
fn conditional(lines: &[DisassemblyLine], index: usize) -> bool {
    let mnemonic = |line: &DisassemblyLine| -> String {
        let word = line.text.split_whitespace().next().unwrap_or_default();
        word.trim_end_matches(".w").trim_end_matches(".n").to_owned()
    };
    if !matches!(lines[index].flow, Flow::Call(_)) {
        return false;
    }
    if !matches!(mnemonic(&lines[index]).as_str(), "bl" | "blx") {
        return true;
    }
    // `it`, `itt`, `ite`, ... cover the next one to four instructions.
    (1..=4).filter_map(|distance| Some((distance, mnemonic(&lines[index.checked_sub(distance)?])))).any(
        |(distance, earlier)| {
            earlier.starts_with("it")
                && earlier.len() <= 5
                && earlier[1..].chars().all(|letter| matches!(letter, 't' | 'e'))
                && earlier.len() > distance
        },
    )
}

/// Where a function parks in an endless loop: the first unconditional backward branch whose body (its target up to
/// it) starts on an instruction and holds no return, indirect jump or branch out (a halt such as `wfi` parks too);
/// as (the loop's first address, the branch's index).
fn endless_loop(lines: &[DisassemblyLine]) -> Option<(u64, usize)> {
    lines.iter().enumerate().find_map(|(index, line)| {
        let Flow::Jump(target) = line.flow else { return None };
        let body = target..=line.address;
        if target > line.address || !lines.iter().any(|line| line.address == target) {
            return None;
        }
        let leaves = lines.iter().filter(|line| body.contains(&line.address)).any(|line| match line.flow {
            Flow::Return | Flow::IndirectJump | Flow::Invalid => true,
            Flow::Jump(to) | Flow::ConditionalJump(to) => !body.contains(&to),
            _ => false,
        });
        (!leaves).then_some((target, index))
    })
}
