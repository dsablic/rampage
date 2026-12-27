//! Which functions of the embedded signature references an application supplies itself, so that no library name may
//! be learned for them (docs/signature-corpus.md, "Embedded firmware set").

use std::collections::{BTreeMap, BTreeSet};

use object::{Object, ObjectSymbol, SymbolKind};
use rampage_loaders::Binary;
use rampage_signatures::{canonical_functions, canonical_name};

/// Thumb `bx lr`, little-endian.
const BX_LR: [u8; 2] = [0x70, 0x47];

/// Override points by name: empty (one `bx lr`) and weak in some reference, and non-weak in none. They are the link
/// stubs of symbols nothing defines (application hooks, linker symbols) and the weak defaults an application replaces
/// (the HAL's `*_MspInit` and `*Callback`, whose -O0 builds are not empty; the CMSIS-RTOS2 wrapper's
/// `vApplicationGetTimerTaskMemory`, whose body is a real one). A stub of a routine another reference defines non-weak
/// (`memset` in a FreeRTOS reference) is that routine.
#[derive(Default)]
pub struct OverridePoints {
    empty: BTreeSet<String>,
    strong: BTreeSet<String>,
}

impl OverridePoints {
    /// Takes in one symbolized reference (`image`, opened as `binary`) and returns the addresses of its functions whose
    /// every symbol is weak and whose body is one `bx lr`.
    pub fn add(&mut self, binary: &Binary, image: &[u8]) -> Result<BTreeSet<u64>, String> {
        let elf = object::File::parse(image).map_err(|error| error.to_string())?;
        let mut empty: BTreeMap<u64, bool> = BTreeMap::new();
        for symbol in elf.symbols().filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() > 0) {
            let address = symbol.address() & !1;
            let is_empty = symbol.is_weak() && symbol.size() == 2 && binary.read(address, 2) == Some(&BX_LR[..]);
            *empty.entry(address).or_insert(true) &= is_empty;
            if !symbol.is_weak()
                && let Ok(name) = symbol.name()
            {
                self.strong.insert(canonical_name(name).into_owned());
            }
        }
        let empty: BTreeSet<u64> = empty.into_iter().filter(|(_, empty)| *empty).map(|(address, _)| address).collect();
        let functions = canonical_functions(binary);
        self.empty.extend(
            empty
                .iter()
                .filter_map(|address| functions.get(address))
                .map(|function| canonical_name(&function.name).into_owned()),
        );
        Ok(empty)
    }

    pub fn merge(&mut self, other: &Self) {
        self.empty.extend(other.empty.iter().cloned());
        self.strong.extend(other.strong.iter().cloned());
    }

    pub fn names(&self) -> BTreeSet<String> {
        self.empty.difference(&self.strong).cloned().collect()
    }
}
