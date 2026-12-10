//! A-profile (ARMv4 to ARMv7-A/R) exception vectors for the `ARM:LE:32:v7` and `ARM:LE:32:v8T` Raw profiles: eight
//! A32 instructions at the vector base (0, 0xFFFF0000 for high vectors, or VBAR), each a branch to its handler.
//! Every slot is reported with its verdict; accepted handlers become the entry (Reset) and seeds, each in the
//! instruction set it is reached in: a `b` stays in A32, an `ldr pc, [pc, #n]` literal with bit 0 set enters Thumb.

use serde::Serialize;

/// Slot names in vector order (ARM ARM B1.8.1).
const NAMES: [&str; 8] = ["Reset", "Undefined", "SVC", "PrefetchAbort", "DataAbort", "Reserved", "IRQ", "FIQ"];
/// The slot ARMv7 leaves unused (the hypervisor trap on ARMv7-A with virtualization); anything may be there.
const RESERVED: usize = 5;
/// Slots that must be branch-shaped (reset included) for the eight words to be a vector table.
const MIN_STUBS: usize = 6;

/// What one vector slot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StubKind {
    /// `ldr pc, [pc, #n]`: the handler is the literal word, its bit 0 selecting Thumb.
    LoadPc,
    /// `b <handler>`: an A32 handler.
    Branch,
    /// `b .`: the slot loops on itself, an unused exception.
    Loop,
    /// No branch: refuses the slot.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionStatus {
    /// A handler inside the mapped code, used as the entry (Reset) or a seed.
    Accepted,
    /// A self-loop or the reserved slot: no handler.
    Unused,
    /// The handler lies outside the mapped code (a RAM handler the program installs), or its literal does.
    OutsideImage,
    /// An A32 handler word that is not word aligned.
    Unaligned,
    /// Not a branch.
    NotABranch,
}

/// One vector slot and the verdict on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExceptionVector {
    pub name: &'static str,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub word: u64,
    pub stub: StubKind,
    pub status: ExceptionStatus,
    /// The handler's first instruction (bit 0 cleared), when the slot branches somewhere.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    /// Whether the handler runs in Thumb state.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub thumb: bool,
}

/// What reading the eight vector slots at `address` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExceptionVectors {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub vectors: Vec<ExceptionVector>,
    /// Set when the words are no vector table (Reset no branch into the code, or fewer than six branch-shaped
    /// slots): no handler becomes the entry or a seed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_reason: Option<String>,
}

impl ExceptionVectors {
    /// The bytes the eight A32 slots take, which are A32 code whatever the profile's default state.
    pub fn slots(&self) -> std::ops::Range<u64> {
        self.address..self.address + 32
    }

    /// The accepted Reset handler of a table that was not refused, with its Thumb state.
    pub fn reset(&self) -> Option<(u64, bool)> {
        // A table that was not refused has an accepted Reset, the first handler.
        self.handlers().next()
    }

    /// Every accepted handler of a table that was not refused, Reset first, with its Thumb state.
    pub fn handlers(&self) -> impl Iterator<Item = (u64, bool)> + '_ {
        self.vectors
            .iter()
            .filter(|vector| self.refused_reason.is_none() && vector.status == ExceptionStatus::Accepted)
            .filter_map(|vector| Some((vector.target?, vector.thumb)))
    }
}

/// Reads the eight A32 vector slots at `address` of little-endian `bytes` mapped at `base`. `in_code` decides which
/// handler addresses hold mapped code. `None` when the slots do not lie inside `bytes`.
pub fn read(bytes: &[u8], base: u64, address: u64, in_code: &dyn Fn(u64) -> bool) -> Option<ExceptionVectors> {
    let word_at = |at: u64| -> Option<u32> {
        let offset = usize::try_from(at.checked_sub(base)?).ok()?;
        Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
    };
    if !address.is_multiple_of(4) {
        return None;
    }
    word_at(address + 28)?;
    let table = address..address + 32;
    let mut vectors = Vec::with_capacity(NAMES.len());
    for (index, name) in NAMES.into_iter().enumerate() {
        let slot = address + 4 * index as u64;
        let word = word_at(slot)?;
        let pc = slot + 8;
        // Only unconditional (cond AL) forms: a vector slot always branches.
        let (stub, handler) = if word & 0xff7f_f000 == 0xe51f_f000 {
            let offset = word & 0xfff;
            let pc32 = pc as u32;
            let literal = if word & (1 << 23) != 0 { pc32.wrapping_add(offset) } else { pc32.wrapping_sub(offset) };
            let literal = Some(u64::from(literal));
            (StubKind::LoadPc, Some(literal.and_then(word_at).map(|value| (u64::from(value), literal))))
        } else if word & 0xff00_0000 == 0xea00_0000 {
            // The 32-bit address space wraps: a backward `b` at 0 or a forward one at 0xFFFF0000 lands across it.
            let offset = (((word << 8) as i32) >> 6) as u32;
            let target = u64::from((pc as u32).wrapping_add(offset));
            if target == slot { (StubKind::Loop, None) } else { (StubKind::Branch, Some(Some((target, None)))) }
        } else {
            (StubKind::Other, None)
        };
        let (status, target, thumb) = match (stub, handler) {
            (StubKind::Loop, _) => (ExceptionStatus::Unused, None, false),
            (StubKind::Other, _) if index == RESERVED => (ExceptionStatus::Unused, None, false),
            (StubKind::Other, _) => (ExceptionStatus::NotABranch, None, false),
            // The literal itself lies outside the mapped bytes.
            (_, Some(None)) | (_, None) => (ExceptionStatus::OutsideImage, None, false),
            (_, Some(Some((value, _)))) => {
                let thumb = stub == StubKind::LoadPc && value & 1 == 1;
                let target = value & !1;
                let status = if !thumb && !target.is_multiple_of(4) {
                    ExceptionStatus::Unaligned
                } else if !in_code(target) {
                    ExceptionStatus::OutsideImage
                } else if table.contains(&target) {
                    // A handler inside the slots is a slot, not a handler.
                    ExceptionStatus::NotABranch
                } else {
                    ExceptionStatus::Accepted
                };
                (status, Some(target), thumb)
            }
        };
        vectors.push(ExceptionVector { name, address: slot, word: u64::from(word), stub, status, target, thumb });
    }
    // A slot branching into the table itself is no vector stub.
    let stubs = vectors
        .iter()
        .filter(|vector| vector.stub != StubKind::Other && vector.status != ExceptionStatus::NotABranch)
        .count();
    let refused_reason = if vectors[0].status != ExceptionStatus::Accepted {
        Some(format!(
            "the Reset slot {:#x} ({:#010x}) is no `b` or `ldr pc, [pc, #n]` into the mapped code",
            address, vectors[0].word
        ))
    } else if stubs < MIN_STUBS {
        Some(format!("only {stubs} of the eight slots at {address:#x} are branches (at least {MIN_STUBS} needed)"))
    } else {
        None
    };
    let refused_reason = refused_reason.map(|reason| {
        format!(
            "not an A-profile exception vector table: {reason}; no handler was used. If the image starts with code, \
             open it without vector_table and give entry instead"
        )
    });
    Some(ExceptionVectors { address, vectors, refused_reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn ldr_pc_literals_and_branches_seed_handlers_in_their_state() {
        // ldr pc, [pc, #24] in every slot but FIQ (b +0x40) and Reserved (nop), literals at 0x20: Reset Thumb.
        let mut words = vec![0xe59f_f018; 8];
        words[5] = 0xe1a0_0000;
        words[7] = 0xea00_000e;
        words.extend([0x101, 0x200, 0x204, 0x208, 0x20c, 0, 0x210, 0]);
        words.resize(0x400 / 4, 0);
        let bytes = image(&words);
        let in_code = |at: u64| at < 0x400;
        let table = read(&bytes, 0, 0, &in_code).unwrap();
        assert_eq!(table.refused_reason, None);
        assert_eq!(table.reset(), Some((0x100, true)));
        let handlers: Vec<_> = table.handlers().collect();
        assert_eq!(
            handlers,
            [
                (0x100, true),
                (0x200, false),
                (0x204, false),
                (0x208, false),
                (0x20c, false),
                (0x210, false),
                (0x5c, false)
            ]
        );
        assert_eq!(table.vectors[5].status, ExceptionStatus::Unused);
        assert_eq!(table.vectors[7].stub, StubKind::Branch);
    }

    #[test]
    fn high_vectors_loops_and_a_handler_outside_the_code() {
        let base = 0xffff_0000;
        // b 0xffff0100, b ., b ., ldr pc, [pc, #0x2c] (literal 0x80000000, outside the code), b ., 0, b ., b .
        let mut words =
            vec![0xea00_003e, 0xeaff_fffe, 0xeaff_fffe, 0xe59f_f02c, 0xeaff_fffe, 0, 0xeaff_fffe, 0xeaff_fffe];
        words.resize(0x200 / 4, 0);
        words[0x40 / 4] = 0x8000_0000;
        let bytes = image(&words);
        let in_code = |at: u64| (base..base + 0x200).contains(&at);
        let table = read(&bytes, base, base, &in_code).unwrap();
        assert_eq!(table.refused_reason, None);
        assert_eq!(table.reset(), Some((base + 0x100, false)));
        assert_eq!(table.vectors[1].status, ExceptionStatus::Unused);
        assert_eq!(table.vectors[3].status, ExceptionStatus::OutsideImage);
        assert_eq!(table.handlers().count(), 1);
    }

    #[test]
    fn branches_wrap_around_the_32_bit_address_space() {
        // At 0xffff0000: b 0xffff0100 for Reset, and FIQ `b` forward past 0xffffffff to 0x40 (outside the code).
        let mut words = vec![0xea00_003e, 0xeaff_fffe, 0xeaff_fffe, 0xeaff_fffe, 0xeaff_fffe, 0, 0xeaff_fffe];
        words.push(0xea00_4007);
        words.resize(0x200 / 4, 0);
        let base = 0xffff_0000;
        let table = read(&image(&words), base, base, &|at| (base..base + 0x200).contains(&at)).unwrap();
        assert_eq!(table.vectors[7].target, Some(0x40));
        assert_eq!(table.vectors[7].status, ExceptionStatus::OutsideImage);
        // At 0: a backward Reset `b` wraps to the top of the address space.
        let mut words = vec![0xeaff_fff0];
        words.resize(8, 0xeaff_fffe);
        let table = read(&image(&words), 0, 0, &|at| at < 0x20).unwrap();
        assert_eq!(table.vectors[0].target, Some(0xffff_ffc8));
    }

    #[test]
    fn a_branch_into_the_table_is_no_stub() {
        // Reset b 0x100, four slots `b` to the slot before (inside the table), reserved, two `b .`: three stubs.
        let mut words = vec![0xea00_003e];
        words.extend([0xeaff_fffd; 4]);
        words.extend([0, 0xeaff_fffe, 0xeaff_fffe]);
        words.resize(0x200 / 4, 0);
        let table = read(&image(&words), 0, 0, &|at| at < 0x200).unwrap();
        assert!(table.refused_reason.as_deref().unwrap().contains("only 3 of the eight"), "{table:?}");
    }

    #[test]
    fn thumb_code_or_data_is_refused() {
        // Thumb-2 startup code (mrc p15 ...) where the vectors would be.
        let words = [0x0f10_ee11, 0x5080_f420, 0x0004_f020, 0x0001_f020, 0x6000_f420, 0x0f10_ee01, 0x0f50_ee11, 0];
        let mut bytes = image(&words);
        bytes.resize(0x100, 0);
        let table = read(&bytes, 0, 0, &|at| at < 0x100).unwrap();
        assert!(table.refused_reason.as_deref().unwrap().contains("Reset slot"));
        assert_eq!(table.handlers().count(), 0);
        assert!(read(&bytes[..16], 0, 0, &|_| true).is_none());
    }

    #[test]
    fn a_table_with_too_few_branches_is_refused() {
        let mut words =
            vec![0xea00_003e, 0xe1a0_0000, 0xe1a0_0000, 0xe1a0_0000, 0xeaff_fffe, 0, 0xeaff_fffe, 0xeaff_fffe];
        words.resize(0x100, 0);
        let table = read(&image(&words), 0, 0, &|at| at < 0x400).unwrap();
        assert!(table.refused_reason.as_deref().unwrap().contains("only 4 of the eight"), "{table:?}");
    }
}
