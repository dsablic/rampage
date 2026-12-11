//! Instruction-set modes at code addresses (ARM/Thumb, MIPS32/MIPS16e) as a decoder sees them: the modes a
//! discovery round supplies, shared by every decoder of the round, and those the decoder learned since.

use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct CodeModes {
    /// The round's modes, shared rather than copied into each of a round's many decoder runs.
    base: Arc<BTreeMap<u64, bool>>,
    /// Modes learned since, at addresses `base` does not hold.
    learned: BTreeMap<u64, bool>,
}

impl CodeModes {
    pub fn get(&self, address: u64) -> Option<bool> {
        self.learned.get(&address).or_else(|| self.base.get(&address)).copied()
    }

    /// Records `mode` at `address` unless a mode is known there already.
    pub fn learn(&mut self, address: u64, mode: bool) {
        if !self.base.contains_key(&address) {
            self.learned.entry(address).or_insert(mode);
        }
    }

    /// Records `mode` at `address` when no mode is known there; returns whether it did, so that
    /// [`CodeModes::forget`] can take it back.
    pub fn learn_new(&mut self, address: u64, mode: bool) -> bool {
        let fresh = self.get(address).is_none();
        if fresh {
            self.learned.insert(address, mode);
        }
        fresh
    }

    /// Forgets a mode learned at `address`; the round's modes stay.
    pub fn forget(&mut self, address: u64) {
        self.learned.remove(&address);
    }

    /// Replaces every mode with `modes`.
    pub fn set(&mut self, modes: &[(u64, bool)]) {
        self.base = Arc::new(modes.iter().copied().collect());
        self.learned.clear();
    }

    /// Replaces every mode with the shared `modes`, without copying them.
    pub fn set_shared(&mut self, modes: &Arc<BTreeMap<u64, bool>>) {
        self.base = Arc::clone(modes);
        self.learned.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_mode_is_kept_and_a_shared_round_is_not_written() {
        let shared = Arc::new(BTreeMap::from([(0x100, true)]));
        let mut modes = CodeModes::default();
        modes.set_shared(&shared);
        modes.learn(0x100, false);
        modes.learn(0x200, false);
        modes.learn(0x200, true);
        assert_eq!((modes.get(0x100), modes.get(0x200), modes.get(0x300)), (Some(true), Some(false), None));
        assert_eq!(shared.len(), 1);
        modes.set(&[(0x300, true)]);
        assert_eq!((modes.get(0x100), modes.get(0x200), modes.get(0x300)), (None, None, Some(true)));
    }
}
