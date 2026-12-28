//! What a named function calls, kept beside its answer in a database built from one program.
//!
//! Such a database may hold one of two functions whose bodies differ only in what they call: a program that prints
//! no floats has `fiprintf` and no `fprintf`. The body alone then answers `fiprintf` for both. The callees say
//! otherwise once they are named themselves, so [`crate::identify_program`] withholds a name they contradict.

use std::collections::{BTreeMap, BTreeSet};

use rampage_loaders::Binary;

use crate::{Body, MaskContext, SignatureDb, canonical_functions, hex};

/// The most calls out of a body that are recorded: bodies told apart by nothing else are short wrappers.
const MAX_CALLEES: usize = 8;
/// Between the callees of one body, in order; an empty name stands for one the reference does not name.
const SEPARATOR: char = '\n';

impl SignatureDb {
    /// Records what each function of `binary` that this database answers for calls, over its symbol size and its
    /// extent in `extents`. `binary` is what the database was built from.
    pub fn record_callees(&mut self, binary: &Binary, extents: &BTreeMap<u64, u64>) {
        let target = binary.target();
        let image = MaskContext::from_binary(binary);
        let functions = canonical_functions(binary);
        let mut disagreeing = BTreeSet::new();
        for symbol in functions.values() {
            let end = symbol.address.saturating_add(symbol.size);
            let discovered = extents.get(&symbol.address).copied().filter(|&found| found != end);
            for end in std::iter::once(end).chain(discovered) {
                let Some(length) = end.checked_sub(symbol.address).filter(|&length| length > 0) else { continue };
                let Some(bytes) = binary.read(symbol.address, length) else { continue };
                let body = Body::new(&target, &image, bytes, symbol.address);
                let Some((hash, calls)) = self.calls_of(&body) else { continue };
                if self.answer(&hash) != Some(&symbol.name) || calls.is_empty() || calls.len() > MAX_CALLEES {
                    continue;
                }
                let names: Vec<&str> = calls
                    .iter()
                    .map(|call| functions.get(call).map_or("", |function| function.name.as_str()))
                    .map(|name| if name.contains(SEPARATOR) { "" } else { name })
                    .collect();
                let names = names.join(&SEPARATOR.to_string());
                if names.len() > crate::compressed::MAX_NAME_BYTES || names.chars().all(|c| c == SEPARATOR) {
                    continue;
                }
                match self.callees.get(&hash) {
                    Some(known) if *known != names => {
                        disagreeing.insert(hash);
                    }
                    Some(_) => {}
                    None => {
                        self.callees.insert(hash, names);
                    }
                }
            }
        }
        self.callees.retain(|hash, _| !disagreeing.contains(hash));
    }

    /// The name the masked hash `hash` has, or the exact hash of a body too short for the scheme.
    pub(crate) fn answer(&self, hash: &str) -> Option<&String> {
        self.entries.get(hash).or_else(|| self.exact.get(hash))
    }

    /// Forgets the callees of answers that are gone.
    pub(crate) fn drop_unanswered_callees(&mut self) {
        let mut callees = std::mem::take(&mut self.callees);
        callees.retain(|hash, _| self.answer(hash).is_some());
        self.callees = callees;
    }

    /// The hash that answers for `body` by itself, and the functions it calls or branches to.
    fn calls_of(&self, body: &Body<'_>) -> Option<(String, Vec<u64>)> {
        let print = body.print(self.scheme)?;
        let hash = print.finish().or_else(|| self.short_arm_hash(body))?;
        Some((hex(&hash), print.outside(body.address..body.address.saturating_add(body.bytes.len() as u64))))
    }

    /// Whether the callees of `body`, which this database answers `name` for, contradict that. One does when it is
    /// a function this database names (`found` gives that name) other than the recorded one, or one refused the
    /// recorded name before (`refused`). The recorded name must be one this database can give: an alias no body
    /// answers to says nothing.
    pub(crate) fn contradicted<'n>(
        &self,
        body: &Body<'_>,
        name: &str,
        found: impl Fn(u64) -> Option<&'n str>,
        refused: impl Fn(u64, &str) -> bool,
        answers: &BTreeSet<&str>,
    ) -> bool {
        let Some((hash, calls)) = self.calls_of(body) else { return false };
        let Some(recorded) = self.callees.get(&hash) else { return false };
        if self.answer(&hash).is_none_or(|answer| answer != name) {
            return false;
        }
        let recorded: Vec<&str> = recorded.split(SEPARATOR).collect();
        calls.len() == recorded.len()
            && calls.iter().zip(recorded).any(|(&call, expected)| {
                answers.contains(expected)
                    && found(call).map_or_else(|| refused(call, expected), |found| found != expected)
            })
    }

    /// Every name this database can answer with.
    pub(crate) fn answers(&self) -> BTreeSet<&str> {
        [&self.entries, &self.exact, &self.calls].into_iter().flat_map(BTreeMap::values).map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LITERAL_POOL_SCHEME, identify_program};

    const LABEL_TWICE: u64 = 0x802_0520;
    const POLL_TWICE: u64 = 0x802_0536;

    fn open(name: &str) -> Binary {
        Binary::open(format!("{}/../../tests/fixtures/objects/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// The database of a program without `poll_twice`, which has the body of `label_twice` and calls another function.
    fn without_the_twin(record: bool) -> SignatureDb {
        let mut binary = open("linked-thumb-symbols");
        binary.symbols.retain(|symbol| symbol.name != "poll_twice");
        let extents = BTreeMap::new();
        let mut database = SignatureDb::from_binary_with_extents_in_scheme(&binary, &extents, LITERAL_POOL_SCHEME);
        if record {
            database.record_callees(&binary, &extents);
        }
        database
    }

    /// The names of the two twins and of what they call in the other program.
    fn twins(databases: &[&SignatureDb]) -> [Option<String>; 4] {
        let binary = open("linked-thumb");
        let functions: Vec<(u64, &[u8])> = [(0x802_04d0, 40), (0x802_04f8, 40), (LABEL_TWICE, 22), (POLL_TWICE, 22)]
            .map(|(address, size)| (address, binary.read(address, size).unwrap()))
            .to_vec();
        let names = identify_program(databases, &binary.target(), &MaskContext::from_binary(&binary), &functions);
        [0x802_04d0, 0x802_04f8, LABEL_TWICE, POLL_TWICE].map(|address| names.get(&address).map(|n| n.to_string()))
    }

    #[test]
    fn a_name_is_withheld_from_a_function_that_calls_others() {
        let named = |names: [&str; 4]| names.map(|name| (!name.is_empty()).then(|| name.to_owned()));
        let bare = without_the_twin(false);
        assert_eq!(twins(&[&bare]), named(["poll_device", "label_length", "label_twice", "label_twice"]));
        let database = without_the_twin(true);
        let expected = named(["poll_device", "label_length", "label_twice", ""]);
        assert_eq!(twins(&[&database]), expected);
        // Saved and loaded again, by either way.
        assert_eq!(twins(&[&SignatureDb::from_json(&database.to_json()).unwrap()]), expected);
        assert_eq!(twins(&[&SignatureDb::from_gzip(&database.to_gzip().unwrap()).unwrap()]), expected);
        // Another database may still name it.
        let next = named(["poll_device", "label_length", "label_twice", "label_twice"]);
        assert_eq!(twins(&[&database, &bare]), next);
    }

    #[test]
    fn callees_follow_their_answer_through_combination() {
        let (bare, recorded) = (without_the_twin(false), without_the_twin(true));
        assert!(bare.callees.is_empty() && !recorded.callees.is_empty());
        let combined = |mut into: SignatureDb, other: &SignatureDb| {
            into.combine(other).unwrap();
            into.callees
        };
        assert_eq!(combined(recorded.clone(), &recorded), recorded.callees);
        // A copy that says nothing of its callees may be the twin.
        assert!(combined(recorded.clone(), &bare).is_empty() && combined(bare.clone(), &recorded).is_empty());
        let empty = SignatureDb::empty(recorded.arch, recorded.scheme);
        assert_eq!(combined(empty.clone(), &recorded), recorded.callees);
        assert_eq!(combined(recorded.clone(), &empty), recorded.callees);
        // A second name for the body ends the answer, and its callees with it.
        let mut both = SignatureDb::from_binary_with_scheme(&open("linked-thumb-symbols"), LITERAL_POOL_SCHEME);
        assert_eq!(both.callee_keys(), 2);
        both.combine(&recorded).unwrap();
        assert!(both.callees.values().all(|names| !names.contains("label_length\nlabel_length")));

        let mut chosen = recorded.clone();
        chosen.retain_names(&BTreeSet::from(["label_length".to_owned()]));
        assert!(chosen.callees.is_empty());
    }
}
