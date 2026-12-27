//! What a function's registers and stack slots hold, as far as that is evident.
//!
//! A slot is followed only while nothing but the function's own stores can have written it. A call given the address
//! of a slot may write it and everything above it (the rest of an array or structure), so those slots are forgotten;
//! so are they at every later call or unknown store once such an address is kept where it is no longer followed.

use super::{REGISTERS, Value};

/// The most slots followed at once; a function's further ones are unknown.
const MAX_SLOTS: usize = 128;
/// Where a block literal's captured variables start, and the most bytes of one looked at.
const BLOCK_HEADER: i32 = 32;
const MAX_BLOCK: i32 = 512;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct State {
    pub registers: [Value; REGISTERS],
    /// Eight-byte slots by offset from the stack pointer on entry, sorted; those not listed are unknown.
    slots: Vec<(i32, Value)>,
    /// The lowest slot whose address is somewhere it is not followed.
    escaped: Option<i32>,
}

impl State {
    pub fn unknown() -> State {
        State { registers: [Value::Unknown; REGISTERS], slots: Vec::new(), escaped: None }
    }

    pub fn slot(&self, offset: i32) -> Value {
        self.slots.binary_search_by_key(&offset, |slot| slot.0).map_or(Value::Unknown, |index| self.slots[index].1)
    }

    /// Stores `value` in the slot at `offset`; `Unknown` for `size` bytes of anything else.
    pub fn store(&mut self, offset: i32, size: u64, value: Value) {
        let end = i64::from(offset) + size as i64;
        self.slots.retain(|&(slot, _)| i64::from(slot) + 8 <= i64::from(offset) || i64::from(slot) >= end);
        if value != Value::Unknown && size == 8 && self.slots.len() < MAX_SLOTS {
            let index = self.slots.partition_point(|slot| slot.0 < offset);
            self.slots.insert(index, (offset, value));
        }
    }

    /// What is at `offset` and above is no longer known. An address kept there may still be used from there.
    fn forget_from(&mut self, offset: i32) {
        let first = self.slots.partition_point(|slot| slot.0 <= offset.saturating_sub(8));
        let addresses = self.slots.drain(first..).filter_map(|(_, value)| stack_address(value));
        if let Some(lowest) = addresses.chain(self.escaped).min() {
            self.escaped = Some(lowest);
        }
    }

    /// The address of `offset` goes where it is not followed: anything may write there from now on.
    pub fn escape(&mut self, offset: i32) {
        self.escaped = Some(self.escaped.map_or(offset, |lowest| lowest.min(offset)));
        self.forget_from(offset);
    }

    /// A store through an address that is not known: to a slot only if its address escaped.
    pub fn stray_store(&mut self) {
        if let Some(offset) = self.escaped {
            self.forget_from(offset);
        }
    }

    /// A call that gets the values of `arguments`, with the stack pointer in register `stack_pointer`: it may write
    /// the slots whose address it is given, those whose address it finds in them, and what lies below the stack
    /// pointer. A block literal is only read, but the variables it shares with its block may change from now on.
    pub fn call(&mut self, arguments: &[usize], stack_pointer: usize) {
        let mut lowest: Option<i32> = None;
        for &register in arguments {
            let Value::Stack(offset) = self.registers[register] else { continue };
            if self.slot(offset) == Value::StackBlock {
                let end = offset.saturating_add(MAX_BLOCK);
                let literal = self.slots.iter().filter(|slot| (offset..end).contains(&slot.0));
                let shared = literal.filter_map(|slot| stack_address(slot.1)).min();
                self.escaped = shared.into_iter().chain(self.escaped).min();
            } else {
                lowest = Some(lowest.map_or(offset, |lowest| lowest.min(offset)));
            }
        }
        while let Some(reached) = lowest.into_iter().chain(self.escaped).min() {
            self.forget_from(reached);
            // The forgotten slots may have held a lower address.
            if self.escaped.is_none_or(|escaped| escaped >= reached) {
                break;
            }
        }
        if let Value::Stack(top) = self.registers[stack_pointer] {
            self.slots.retain(|slot| slot.0 >= top);
        }
    }

    /// Where control flow joins, a register or slot keeps what the paths agree on.
    pub fn join(&self, other: &State) -> State {
        let mut joined = self.clone();
        joined.escaped = [self.escaped, other.escaped].into_iter().flatten().min();
        for (value, &theirs) in joined.registers.iter_mut().zip(&other.registers) {
            *value = value.join(theirs);
        }
        joined.slots.retain_mut(|(offset, value)| {
            *value = value.join(other.slot(*offset));
            *value != Value::Unknown
        });
        // An address on one path only is no longer followed, but may still be used.
        for (&ours, &theirs) in self.registers.iter().zip(&other.registers) {
            if ours != theirs {
                for offset in [ours, theirs].into_iter().filter_map(stack_address) {
                    joined.escape(offset);
                }
            }
        }
        for (state, against) in [(self, other), (other, self)] {
            for &(offset, value) in &state.slots {
                if let Some(address) = stack_address(value).filter(|_| against.slot(offset) != value) {
                    joined.escape(address);
                }
            }
        }
        joined
    }

    /// What the captured variables of the block whose literal starts at `offset` hold, by their offset in it, with
    /// the block's code. A literal is its class, flags, code, descriptor and then the variables.
    pub fn block(&self, offset: i32) -> Option<(u64, Vec<(i32, Value)>)> {
        let Value::Code(code) = self.slot(offset.checked_add(16)?) else { return None };
        if self.slot(offset) != Value::StackBlock {
            return None;
        }
        // Slots beyond the literal's end are ones its code does not read.
        let captured = self.slots.iter().filter_map(|&(slot, value)| {
            let at = slot.checked_sub(offset)?;
            ((BLOCK_HEADER..MAX_BLOCK).contains(&at) && value.is_typed()).then_some((at, value))
        });
        Some((code, captured.collect()))
    }
}

fn stack_address(value: Value) -> Option<i32> {
    match value {
        Value::Stack(offset) => Some(offset),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP: usize = 4;

    fn state(slots: &[(i32, u32)]) -> State {
        let mut state = State::unknown();
        state.registers[SP] = Value::Stack(-0x100);
        for &(offset, selector) in slots {
            state.store(offset, 8, Value::Selector(selector));
        }
        state
    }

    fn held(state: &State) -> Vec<i32> {
        state.slots.iter().map(|slot| slot.0).collect()
    }

    #[test]
    fn overlapping_stores_replace_what_a_slot_held() {
        let mut slots = state(&[(-0x20, 1), (-0x18, 2), (-0x10, 3)]);
        assert_eq!(slots.slot(-0x18), Value::Selector(2));
        slots.store(-0x14, 8, Value::Selector(4));
        assert_eq!(held(&slots), [-0x20, -0x14]);
        slots.store(-0x20, 16, Value::Unknown);
        assert!(held(&slots).is_empty());
    }

    #[test]
    fn a_call_forgets_the_slots_it_can_reach() {
        let mut given = state(&[(-0x40, 1), (-0x30, 2), (-0x20, 3)]);
        given.registers[7] = Value::Stack(-0x30);
        let mut kept = given.clone();
        given.call(&[7], SP);
        assert_eq!(held(&given), [-0x40]);
        // Not an argument: the address stays in its register, and only later uses matter.
        kept.call(&[6], SP);
        assert_eq!(held(&kept), [-0x40, -0x30, -0x20]);
        // An address in a slot is within reach only of what can read the slot.
        kept.store(-0x50, 8, Value::Stack(-0x40));
        kept.call(&[6], SP);
        assert_eq!(held(&kept), [-0x50, -0x40, -0x30, -0x20]);
        kept.registers[7] = Value::Stack(-0x50);
        kept.call(&[7], SP);
        assert!(held(&kept).is_empty() && kept.escaped == Some(-0x40));
        // What is below the stack pointer belongs to the callee.
        let mut below = state(&[(-0x108, 1), (-0x100, 2)]);
        below.call(&[], SP);
        assert_eq!(held(&below), [-0x100]);
    }

    #[test]
    fn a_call_reads_a_block_literal_and_writes_what_it_shares() {
        let mut state = state(&[(-0x80, 1), (-0x40, 2), (-0x38, 3), (-0x20, 4)]);
        state.store(-0x78, 8, Value::StackBlock);
        state.store(-0x68, 8, Value::Code(0x1000));
        let object = Value::Object { class: 9, exact: false, origin: super::super::Origin::Alloc };
        state.store(-0x58, 8, object);
        state.store(-0x50, 8, Value::Stack(-0x38));
        assert_eq!(state.block(-0x78), Some((0x1000, vec![(0x20, object)])));
        assert_eq!(state.block(-0x58), None);
        state.registers[7] = Value::Stack(-0x78);
        state.call(&[7], SP);
        // The variable at -0x38 is shared; the literal and what lies below the variable are as they were.
        assert_eq!(held(&state), [-0x80, -0x78, -0x68, -0x58, -0x50, -0x40]);
        state.store(-0x38, 8, object);
        state.call(&[], SP);
        assert_eq!(state.slot(-0x38), Value::Unknown);
    }

    #[test]
    fn escaped_addresses_stay_within_reach() {
        let mut state = state(&[(-0x40, 1), (-0x30, 2)]);
        state.stray_store();
        assert_eq!(held(&state), [-0x40, -0x30]);
        state.escape(-0x30);
        state.store(-0x30, 8, Value::Selector(5));
        assert_eq!(held(&state), [-0x40, -0x30]);
        state.stray_store();
        assert_eq!(held(&state), [-0x40]);
    }

    #[test]
    fn joins_keep_what_every_path_agrees_on() {
        let mut left = state(&[(-0x40, 1), (-0x30, 2), (-0x20, 3)]);
        let right = state(&[(-0x40, 1), (-0x30, 9), (-0x18, 3)]);
        assert_eq!(held(&left.join(&right)), [-0x40]);
        // The address of a slot on one path only: a store through it is not seen as one to the slot.
        left.registers[3] = Value::Stack(-0x40);
        let joined = left.join(&right);
        assert!(held(&joined).is_empty() && joined.registers[3] == Value::Unknown);
        assert_eq!(joined.escaped, Some(-0x40));
    }
}
