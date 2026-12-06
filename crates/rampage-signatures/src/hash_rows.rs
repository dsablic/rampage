//! Hash rows: a database's hash namespaces (masked-hash answers, callee-key answers and their tombstones) as one
//! value that can be computed from bodies elsewhere, checked against another database and merged into it.
//!
//! The flywheel's hashed arm (docs/flywheel.md, "Hashed rows") builds a database from function bodies with
//! [`body_hashes`] and [`SignatureDb::add_hashes`], withholds every answer that names other code
//! ([`SignatureDb::withhold`]), and ships the result inside a bundled database as [`HashRows`]: SHA-256 keys and
//! names, never the bytes they were computed from. Exact (scheme 1) answers are not part of it, as no bundled
//! database ships them.

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::Target;
use serde::{Deserialize, Serialize};

use crate::{
    CURRENT_SCHEME, FunctionHash, LEGACY_SCHEME, MaskContext, SignatureDb, fingerprint_scheme, function_hash, hex,
};

/// The hashes of one function body as a database records it: the masked hash under the database's scheme, the exact
/// (scheme 1) hash, and the callee key when every function the body branches to outside itself is named; with the
/// body's length in bytes and how many direct branches and calls it makes to targets outside itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyHashes {
    pub masked: FunctionHash,
    pub exact: Option<FunctionHash>,
    pub callees: Option<FunctionHash>,
    pub len: usize,
    pub external_branches: usize,
}

/// The hashes of the body `bytes` at `address` under `scheme`, as building a database from a binary records them;
/// `callee` names branch targets for the callee key. `None` when the body fails the scheme's confidence gate.
pub fn body_hashes<'n>(
    scheme: u32,
    target: &Target,
    image: &MaskContext,
    bytes: &[u8],
    address: u64,
    callee: impl Fn(u64) -> Option<&'n str>,
) -> Option<BodyHashes> {
    let print = fingerprint_scheme(scheme, target, image, bytes, address)?;
    let body = address..address.saturating_add(bytes.len() as u64);
    let external_branches = print.branch_targets.iter().filter(|target| !body.contains(target)).count();
    let callees = print.callee_key(body, callee);
    let masked = print.finish()?;
    let exact = (scheme != LEGACY_SCHEME).then(|| function_hash(target, bytes, address)).flatten();
    Some(BodyHashes { masked, exact, callees, len: bytes.len(), external_branches })
}

/// Answers of a library that a program can also reach through a DLL (the MSVC runtime's UCRT, VC runtime and C++
/// library as `ucrtbase.dll`, `vcruntime140.dll` and `msvcp140.dll`): masked-hash and callee-key answers (`keys`)
/// whose names only the library's static form defines, so in an image that imports one of `dlls` they would name
/// code the image does not hold. Such a key does not answer there: identification treats it as a collision
/// ([`MaskContext::imports`]). The list holds the keys of the rows that carry it, so it never touches another
/// source's answers, even of the same name (a statically linked musl or MinGW `printf` in an image that also
/// imports the UCRT).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DllKeys {
    /// Lowercase prefixes of DLL names (`ucrtbase`, `api-ms-win-crt-`).
    pub dlls: BTreeSet<String>,
    /// Masked hashes and callee keys, lowercase hex SHA-256.
    pub keys: BTreeSet<String>,
}

impl DllKeys {
    /// Whether an image importing `imports` (lowercase DLL names) links this list's library dynamically.
    fn imported_by(&self, imports: &[String]) -> bool {
        imports.iter().any(|dll| self.dlls.iter().any(|prefix| dll.starts_with(prefix.as_str())))
    }
}

/// Checks a database's [`DllKeys`]: every list names at least one DLL prefix, lowercase and non-empty, and its keys
/// are canonical hashes.
pub fn validate_dll_keys(lists: &[DllKeys]) -> Result<(), &'static str> {
    for list in lists {
        if list.dlls.is_empty()
            || list.dlls.iter().any(|dll| dll.is_empty() || dll.len() > 255 || *dll != dll.to_ascii_lowercase())
        {
            return Err("invalid DLL name prefix");
        }
        if !list.keys.iter().all(|key| crate::compressed::valid_hash(key)) {
            return Err("noncanonical hash");
        }
    }
    Ok(())
}

/// Adds `keys` to `lists`: into the list of the same DLLs, or as a new one.
pub(crate) fn merge_dll_keys(lists: &mut Vec<DllKeys>, keys: &DllKeys) {
    if keys.keys.is_empty() {
        return;
    }
    match lists.iter_mut().find(|list| list.dlls == keys.dlls) {
        Some(list) => list.keys.extend(keys.keys.iter().cloned()),
        None => lists.push(keys.clone()),
    }
}

/// `lists` cut to the keys `keep` accepts, without lists left empty.
fn retain_dll_keys(lists: &[DllKeys], keep: impl Fn(&String) -> bool) -> Vec<DllKeys> {
    lists
        .iter()
        .map(|list| DllKeys {
            dlls: list.dlls.clone(),
            keys: list.keys.iter().filter(|key| keep(key)).cloned().collect(),
        })
        .filter(|list| !list.keys.is_empty())
        .collect()
}

/// A database's hash namespaces without its exact answers: what a bundled database may hold of a body, keys and
/// names only. Keys are lowercase hex SHA-256 values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashRows {
    /// Masked hash to name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, String>,
    /// Callee key to name, consulted only for a masked hash in `ambiguous`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub calls: BTreeMap<String, String>,
    /// Masked hashes that never answer: seen with more than one name, or withheld.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ambiguous: BTreeSet<String>,
    /// Callee keys that never answer.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ambiguous_calls: BTreeSet<String>,
    /// Answers not given in an image that imports their library's DLL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dll_keys: Vec<DllKeys>,
}

impl HashRows {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.calls.is_empty()
            && self.ambiguous.is_empty()
            && self.ambiguous_calls.is_empty()
            && self.dll_keys.iter().all(|list| list.keys.is_empty())
    }

    /// How many keys it holds in all.
    pub fn len(&self) -> usize {
        self.entries.len() + self.calls.len() + self.ambiguous.len() + self.ambiguous_calls.len()
    }

    /// `self` and `other` together; a key both hold must agree.
    pub fn union(&self, other: &HashRows) -> Result<HashRows, String> {
        let mut out = self.clone();
        for (map, theirs) in [(&mut out.entries, &other.entries), (&mut out.calls, &other.calls)] {
            for (key, name) in theirs {
                if map.get(key).is_some_and(|ours| ours != name) {
                    return Err(format!("hash {key} has two names, {} and {name}", map[key]));
                }
                map.insert(key.clone(), name.clone());
            }
        }
        out.ambiguous.extend(other.ambiguous.iter().cloned());
        out.ambiguous_calls.extend(other.ambiguous_calls.iter().cloned());
        for keys in &other.dll_keys {
            merge_dll_keys(&mut out.dll_keys, keys);
        }
        Ok(out)
    }

    /// Every name an answer carries.
    pub fn names(&self) -> BTreeSet<&str> {
        self.entries.values().chain(self.calls.values()).map(String::as_str).collect()
    }

    /// `self` without the keys in `keys`, answers and tombstones alike.
    pub fn without(&self, keys: &BTreeSet<String>) -> HashRows {
        let answers = |map: &BTreeMap<String, String>| {
            map.iter().filter(|(key, _)| !keys.contains(*key)).map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let tombstones = |set: &BTreeSet<String>| set.difference(keys).cloned().collect();
        HashRows {
            entries: answers(&self.entries),
            calls: answers(&self.calls),
            ambiguous: tombstones(&self.ambiguous),
            ambiguous_calls: tombstones(&self.ambiguous_calls),
            dll_keys: retain_dll_keys(&self.dll_keys, |key| !keys.contains(key)),
        }
    }
}

impl SignatureDb {
    /// An empty scheme-2 database for `arch`, to fill with [`SignatureDb::add_hashes`].
    pub fn empty_current(arch: rampage_arch::Arch) -> SignatureDb {
        SignatureDb::empty(arch, CURRENT_SCHEME)
    }

    /// Records one body under `name`, as building from a binary records each named function: a masked hash seen
    /// with a second name is ambiguous for good, and the bodies behind it fall back to their exact hash and callee
    /// key.
    pub fn add_hashes(&mut self, hashes: &BodyHashes, name: &str) {
        self.add(hashes.masked, hashes.exact, hashes.callees, name);
    }

    /// Makes the masked hash `hash` answer only through callee keys, as a hash seen with two names does: its answer,
    /// becomes a tombstone, and the callee keys recorded for its bodies answer in its place. Returns whether there
    /// was an answer; a hash without one is left as it is.
    pub fn require_callees(&mut self, hash: &FunctionHash) -> bool {
        let hash = hex(hash);
        if !self.entries.contains_key(&hash) {
            return false;
        }
        self.make_ambiguous(hash);
        true
    }

    /// Lists every masked-hash and callee-key answer this database now gives under one of `names` as not given in
    /// an image importing any of `dlls` ([`DllKeys`]). Answers added later are not listed: call it again after
    /// anything that adds answers (withholding a masked hash promotes its callee keys). Returns how many keys the
    /// lists gained.
    pub fn mark_dynamic(&mut self, dlls: &BTreeSet<String>, names: &BTreeSet<String>) -> usize {
        let keys: BTreeSet<String> = self
            .entries
            .iter()
            .chain(&self.calls)
            .filter(|(_, name)| names.contains(*name))
            .map(|(key, _)| key.clone())
            .collect();
        let before: usize = self.dll_keys.iter().map(|list| list.keys.len()).sum();
        merge_dll_keys(&mut self.dll_keys, &DllKeys { dlls: dlls.clone(), keys });
        self.dll_keys.iter().map(|list| list.keys.len()).sum::<usize>() - before
    }

    /// Whether the answer under `key` is one not given in `image`, as it imports the DLL of a list holding `key`.
    pub(crate) fn linked_dynamically(&self, image: &MaskContext, key: &str) -> bool {
        !image.imports().is_empty()
            && self.dll_keys.iter().any(|list| list.keys.contains(key) && list.imported_by(image.imports()))
    }

    /// The names of the answers this database does not give in `image` ([`DllKeys`]): code the image reaches
    /// through a DLL, so other evidence (the call graph) must not name it either.
    pub fn dynamically_linked_names(&self, image: &MaskContext) -> BTreeSet<&str> {
        self.dll_keys
            .iter()
            .filter(|list| list.imported_by(image.imports()))
            .flat_map(|list| &list.keys)
            .filter_map(|key| self.entries.get(key).or_else(|| self.calls.get(key)))
            .map(String::as_str)
            .collect()
    }

    /// Drops every exact (scheme 1) answer and tombstone: no bundled database ships them.
    pub fn drop_exact(&mut self) {
        self.exact.clear();
        self.ambiguous_exact.clear();
        self.entry_exact.clear();
    }

    /// Drops every masked-hash and callee-key answer whose name `keep` refuses, leaving no tombstone: a body it named
    /// is then unknown to this database. Returns how many answers went.
    pub fn retain_answers(&mut self, keep: impl Fn(&str) -> bool) -> usize {
        let before = self.entries.len() + self.calls.len();
        self.entries.retain(|_, name| keep(name));
        self.calls.retain(|_, name| keep(name));
        let entries = &self.entries;
        self.entry_calls.retain(|hash, _| entries.contains_key(hash));
        self.entry_exact.retain(|hash, _| entries.contains_key(hash));
        before - self.entries.len() - self.calls.len()
    }

    /// Stops the answer this database gives the body `bytes` at `address` (with `callee` naming its branch targets,
    /// as identification does) from ever being given again: a masked answer becomes ambiguous (its bodies falling
    /// back to their exact hash and callee key), an exact or callee-key answer a tombstone. Returns whether there was
    /// an answer to withhold; called again until it returns `false`, every lookup path for the body is closed.
    pub fn withhold<'n>(
        &mut self,
        target: &Target,
        image: &MaskContext,
        bytes: &[u8],
        address: u64,
        callee: impl Fn(u64) -> Option<&'n str>,
    ) -> bool {
        let Some(print) = fingerprint_scheme(self.scheme, target, image, bytes, address) else { return false };
        let key = print.callee_key(address..address.saturating_add(bytes.len() as u64), callee).map(|key| hex(&key));
        let Some(hash) = print.finish().map(|hash| hex(&hash)) else { return false };
        if self.entries.contains_key(&hash) {
            self.make_ambiguous(hash);
            return true;
        }
        if let Some(exact) = function_hash(target, bytes, address).map(|exact| hex(&exact))
            && self.exact.remove(&exact).is_some()
        {
            self.ambiguous_exact.insert(exact);
            return true;
        }
        if self.ambiguous.contains(&hash)
            && let Some(key) = key
            && self.calls.remove(&key).is_some()
        {
            self.ambiguous_calls.insert(key);
            return true;
        }
        false
    }

    /// This database's hash rows (see [`HashRows`]): its masked and callee-key answers and tombstones.
    pub fn hash_rows(&self) -> HashRows {
        HashRows {
            entries: self.entries.clone(),
            calls: self.calls.clone(),
            ambiguous: self.ambiguous.clone(),
            ambiguous_calls: self.ambiguous_calls.clone(),
            // Only keys that still answer: a withheld answer's key has nothing left to hold back.
            dll_keys: retain_dll_keys(&self.dll_keys, |key| {
                self.entries.contains_key(key) || self.calls.contains_key(key)
            }),
        }
    }

    /// The rows of `rows` this database holds no key of, in neither the answers nor the tombstones of the same
    /// kind, so adding them changes no answer its masked-hash and callee-key namespaces give now
    /// ([`SignatureDb::insert_hash_rows`]). Its PAT namespace answers only where those namespaces know nothing, so a
    /// new key for a body a PAT row names would hide that answer: the hashed arm leaves out the bodies the bundled
    /// PAT rows name for that reason (docs/flywheel.md, "Hashed rows").
    pub fn absent_hash_rows(&self, rows: &HashRows) -> HashRows {
        let masked = |key: &String| !self.entries.contains_key(key) && !self.ambiguous.contains(key);
        let calls = |key: &String| !self.calls.contains_key(key) && !self.ambiguous_calls.contains(key);
        let entries: BTreeMap<String, String> =
            rows.entries.iter().filter(|(key, _)| masked(key)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let calls_kept: BTreeMap<String, String> =
            rows.calls.iter().filter(|(key, _)| calls(key)).map(|(k, v)| (k.clone(), v.clone())).collect();
        // A list covers only the answers that come along: never a key this database answers already.
        let dll_keys = retain_dll_keys(&rows.dll_keys, |key| entries.contains_key(key) || calls_kept.contains_key(key));
        HashRows {
            entries,
            calls: calls_kept,
            ambiguous: rows.ambiguous.iter().filter(|key| masked(key)).cloned().collect(),
            ambiguous_calls: rows.ambiguous_calls.iter().filter(|key| calls(key)).cloned().collect(),
            dll_keys,
        }
    }

    /// Adds `rows`, every key of which must be absent here ([`SignatureDb::absent_hash_rows`]): an error otherwise,
    /// with nothing changed.
    pub fn insert_hash_rows(&mut self, rows: &HashRows) -> Result<(), String> {
        let absent = self.absent_hash_rows(rows);
        if absent != *rows {
            return Err(format!(
                "{} of {} hash rows are keys the {} database holds already",
                rows.len() - absent.len(),
                rows.len(),
                self.arch
            ));
        }
        self.entries.extend(rows.entries.iter().map(|(k, v)| (k.clone(), v.clone())));
        self.calls.extend(rows.calls.iter().map(|(k, v)| (k.clone(), v.clone())));
        self.ambiguous.extend(rows.ambiguous.iter().cloned());
        self.ambiguous_calls.extend(rows.ambiguous_calls.iter().cloned());
        for keys in &rows.dll_keys {
            merge_dll_keys(&mut self.dll_keys, keys);
        }
        Ok(())
    }

    /// Takes out `rows`, every key of which must be here as given: an error otherwise, with nothing changed.
    pub fn remove_hash_rows(&mut self, rows: &HashRows) -> Result<(), String> {
        let present = rows.entries.iter().all(|(key, name)| self.entries.get(key) == Some(name))
            && rows.calls.iter().all(|(key, name)| self.calls.get(key) == Some(name))
            && rows.ambiguous.iter().all(|key| self.ambiguous.contains(key))
            && rows.ambiguous_calls.iter().all(|key| self.ambiguous_calls.contains(key))
            && rows.dll_keys.iter().all(|keys| {
                self.dll_keys.iter().any(|list| list.dlls == keys.dlls && list.keys.is_superset(&keys.keys))
            });
        if !present {
            return Err(format!("the {} database does not hold every hash row to remove", self.arch));
        }
        for key in rows.entries.keys() {
            self.entries.remove(key);
        }
        for key in rows.calls.keys() {
            self.calls.remove(key);
        }
        for key in &rows.ambiguous {
            self.ambiguous.remove(key);
        }
        for key in &rows.ambiguous_calls {
            self.ambiguous_calls.remove(key);
        }
        // The keys are the removed rows' own, so this takes out only what they brought.
        for keys in &rows.dll_keys {
            for list in self.dll_keys.iter_mut().filter(|list| list.dlls == keys.dlls) {
                list.keys.retain(|key| !keys.keys.contains(key));
            }
        }
        self.dll_keys.retain(|list| !list.keys.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rampage_arch::Arch;

    use super::*;

    fn target() -> Target {
        Target {
            arch: Arch::X86_64,
            big_endian: false,
            data_big_endian: false,
            thumb: std::sync::Arc::new([]),
            global_pointer: None,
            got: None,
            m_profile: false,
            mips16: false,
        }
    }

    // push rbp; mov rbp, rsp; mov eax, imm; add eax, 0x1234; imul eax, eax, 7; pop rbp; ret
    fn body(value: u8) -> Vec<u8> {
        vec![
            0x55, 0x48, 0x89, 0xe5, 0xb8, value, 0x00, 0x00, 0x00, 0x05, 0x34, 0x12, 0x00, 0x00, 0x6b, 0xc0, 0x07,
            0x5d, 0xc3,
        ]
    }

    fn hashes(bytes: &[u8]) -> BodyHashes {
        body_hashes(CURRENT_SCHEME, &target(), &MaskContext::default(), bytes, 0x1000, |_| None).unwrap()
    }

    #[test]
    fn rows_built_from_bodies_answer_and_withholding_closes_every_path() {
        let mut db = SignatureDb::empty_current(Arch::X86_64);
        db.add_hashes(&hashes(&body(1)), "one");
        db.add_hashes(&hashes(&body(2)), "two");
        let context = MaskContext::default();
        assert_eq!(db.identify_in(&target(), &context, &body(1), 0x1000), Some("one"));
        assert!(db.withhold(&target(), &context, &body(1), 0x1000, |_| None));
        // The masked hash is now ambiguous; the exact fallback still answers until it is withheld too.
        assert_eq!(db.identify_in(&target(), &context, &body(1), 0x1000), Some("one"));
        assert!(db.withhold(&target(), &context, &body(1), 0x1000, |_| None));
        assert_eq!(db.identify_in(&target(), &context, &body(1), 0x1000), None);
        assert!(!db.withhold(&target(), &context, &body(1), 0x1000, |_| None));
        assert_eq!(db.identify_in(&target(), &context, &body(2), 0x1000), Some("two"));
    }

    /// A hash that must answer through its callee key: its answer becomes a tombstone, and the key of the body's
    /// callees answers instead; a hash without an answer is left alone.
    #[test]
    fn requiring_callees_leaves_only_the_callee_key() {
        // call rel32; add rax, 8; ret: a short body that calls another function.
        let bytes = [0xe8, 0x00, 0x10, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x08, 0x48, 0x83, 0xc0, 0x10, 0xc3];
        let named = |_: u64| Some("getter");
        let hashes = body_hashes(CURRENT_SCHEME, &target(), &MaskContext::default(), &bytes, 0x1000, named).unwrap();
        assert_eq!(hashes.external_branches, 1);
        assert_eq!(hashes.len, bytes.len());
        let mut db = SignatureDb::empty_current(Arch::X86_64);
        db.add_hashes(&hashes, "accessor");
        assert!(db.require_callees(&hashes.masked));
        assert!(!db.require_callees(&hashes.masked), "already a tombstone");
        db.drop_exact();
        let context = MaskContext::default();
        assert_eq!(db.identify_in(&target(), &context, &bytes, 0x1000), None);
        assert_eq!(db.identify_with_callees(&target(), &context, &bytes, 0x1000, named), Some("accessor"));
        let other = |_: u64| Some("program_getter");
        assert_eq!(db.identify_with_callees(&target(), &context, &bytes, 0x1000, other), None);
        let unknown = hashes_of(&body(9));
        assert!(!db.require_callees(&unknown.masked));
        assert!(!db.hash_rows().ambiguous.contains(&hex(&unknown.masked)));
    }

    fn hashes_of(bytes: &[u8]) -> BodyHashes {
        hashes(bytes)
    }

    /// A listed answer is not given in an image importing its DLL, and only there; another database's answer of the
    /// same name, and an answer under the same name by another key, still are. The lists survive saving, loading
    /// and the hash-row round trip, and removing the rows takes out only their own keys.
    #[test]
    fn dll_keys_hold_back_only_their_own_answers_where_the_dll_is_imported() {
        let dlls = BTreeSet::from(["ucrtbase".to_owned(), "api-ms-win-crt-".to_owned()]);
        let mut db = SignatureDb::empty_current(Arch::X86_64);
        db.add_hashes(&hashes(&body(1)), "printf");
        db.add_hashes(&hashes(&body(2)), "kept");
        assert_eq!(db.mark_dynamic(&dlls, &BTreeSet::from(["printf".to_owned()])), 1);
        // Another source's `printf`, under its own key, as a musl or MinGW build links it statically.
        let mut other = SignatureDb::empty_current(Arch::X86_64);
        other.add_hashes(&hashes(&body(3)), "printf");
        let dynamic = MaskContext::default().with_imports(["API-MS-WIN-CRT-STDIO-L1-1-0.DLL", "KERNEL32.dll"]);
        let ordinary = MaskContext::default().with_imports(["kernel32.dll"]);
        let functions: [(u64, &[u8]); 3] = [(0x1000, &body(1)), (0x2000, &body(2)), (0x3000, &body(3))];
        let named = |image: &MaskContext| {
            crate::identify_program(&[&db, &other], &target(), image, &functions)
                .into_iter()
                .map(|(address, name)| (address, name.into_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(named(&dynamic), [(0x2000, "kept".to_owned()), (0x3000, "printf".to_owned())]);
        assert_eq!(named(&ordinary).len(), 3);
        assert_eq!(named(&MaskContext::default()).len(), 3);
        assert_eq!(db.dynamically_linked_names(&dynamic), BTreeSet::from(["printf"]));
        assert!(db.dynamically_linked_names(&ordinary).is_empty());

        for loaded in
            [SignatureDb::from_gzip(&db.to_gzip().unwrap()).unwrap(), SignatureDb::from_json(&db.to_json()).unwrap()]
        {
            assert_eq!(loaded.identify_in(&target(), &dynamic, &body(1), 0x1000), None);
            assert_eq!(loaded.identify_in(&target(), &ordinary, &body(1), 0x1000), Some("printf"));
        }

        let rows = db.hash_rows();
        assert_eq!(rows.dll_keys.len(), 1);
        let mut base = SignatureDb::empty_current(Arch::X86_64);
        base.add_hashes(&hashes(&body(4)), "printf");
        let before = base.to_json();
        base.insert_hash_rows(&base.absent_hash_rows(&rows)).unwrap();
        assert_eq!(base.identify_in(&target(), &dynamic, &body(1), 0x1000), None);
        assert_eq!(base.identify_in(&target(), &dynamic, &body(4), 0x1000), Some("printf"));
        base.remove_hash_rows(&rows).unwrap();
        assert_eq!(base.to_json(), before);

        // A withheld answer's key leaves the lists.
        db.withhold(&target(), &MaskContext::default(), &body(1), 0x1000, |_| None);
        db.drop_exact();
        assert!(db.hash_rows().dll_keys.is_empty());

        let upper = DllKeys { dlls: BTreeSet::from(["UCRT".to_owned()]), keys: BTreeSet::new() };
        assert_eq!(validate_dll_keys(&[upper]), Err("invalid DLL name prefix"));
        let short = DllKeys { dlls, keys: BTreeSet::from(["abc".to_owned()]) };
        assert_eq!(validate_dll_keys(&[short]), Err("noncanonical hash"));
    }

    #[test]
    fn rows_merge_only_where_the_database_has_no_key_and_come_out_again() {
        let mut shipped = SignatureDb::empty_current(Arch::X86_64);
        shipped.add_hashes(&hashes(&body(1)), "elf_one");
        let mut msvc = SignatureDb::empty_current(Arch::X86_64);
        msvc.add_hashes(&hashes(&body(1)), "msvc_one");
        msvc.add_hashes(&hashes(&body(2)), "msvc_two");
        msvc.drop_exact();
        let rows = shipped.absent_hash_rows(&msvc.hash_rows());
        assert_eq!(rows.names(), BTreeSet::from(["msvc_two"]));
        let before = shipped.to_json();
        assert!(shipped.insert_hash_rows(&msvc.hash_rows()).is_err(), "a held key is refused");
        assert_eq!(shipped.to_json(), before);
        shipped.insert_hash_rows(&rows).unwrap();
        let context = MaskContext::default();
        assert_eq!(shipped.identify_in(&target(), &context, &body(1), 0x1000), Some("elf_one"));
        assert_eq!(shipped.identify_in(&target(), &context, &body(2), 0x1000), Some("msvc_two"));
        shipped.remove_hash_rows(&rows).unwrap();
        assert_eq!(shipped.to_json(), before);
        assert!(shipped.remove_hash_rows(&rows).is_err());
    }
}
