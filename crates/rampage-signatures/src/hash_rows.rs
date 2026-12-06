//! Hash rows: a database's hash namespaces (masked-hash answers, callee-key answers and their tombstones) as one
//! value that can be computed from bodies elsewhere, checked against another database and merged into it.
//!
//! The flywheel's hashed arm (docs/flywheel.md, "Hashed rows") builds a database from function bodies with
//! [`body_hashes`] and [`SignatureDb::add_hashes`], withholds every answer that names other code
//! ([`SignatureDb::withhold`]), and ships the result inside a bundled database as [`HashRows`]: SHA-256 keys and
//! names, never the bytes they were computed from. Exact (scheme 1) answers are not part of it, as no bundled
//! database ships them.

use std::borrow::Cow;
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

/// Names of a library that a program can also reach through a DLL (the MSVC runtime's UCRT, VC runtime and C++
/// library as `ucrtbase.dll`, `vcruntime140.dll` and `msvcp140.dll`): only the library's static form defines them,
/// so in an image that imports one of `dlls` they name code the image does not hold. Identification gives none of
/// them there ([`drop_dynamically_linked`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DllNames {
    /// Lowercase prefixes of DLL names (`ucrtbase`, `api-ms-win-crt-`).
    pub dlls: BTreeSet<String>,
    pub names: BTreeSet<String>,
}

/// Checks a database's [`DllNames`]: every list names at least one DLL prefix, lowercase and non-empty, and its
/// names are valid function names.
pub fn validate_dll_names(lists: &[DllNames]) -> Result<(), &'static str> {
    for list in lists {
        if list.dlls.is_empty()
            || list.dlls.iter().any(|dll| dll.is_empty() || dll.len() > 255 || *dll != dll.to_ascii_lowercase())
        {
            return Err("invalid DLL name prefix");
        }
        if list.names.iter().any(|name| name.is_empty() || name.len() > 4096 || name.contains('\0')) {
            return Err("invalid function name");
        }
    }
    Ok(())
}

/// Adds `names` to `lists`: into the list of the same DLLs, or as a new one.
pub(crate) fn merge_dll_names(lists: &mut Vec<DllNames>, names: &DllNames) {
    match lists.iter_mut().find(|list| list.dlls == names.dlls) {
        Some(list) => list.names.extend(names.names.iter().cloned()),
        None => lists.push(names.clone()),
    }
}

/// Removes from `names` every name that `databases[index]` (the database that gave it) says the image cannot hold:
/// one of its [`DllNames`] whose DLLs the image imports (`imports`: the imported DLLs' names, any case). Names other
/// databases gave are kept. Returns how many went.
pub fn drop_dynamically_linked<'d>(
    databases: &[&SignatureDb],
    imports: &[String],
    names: &mut BTreeMap<u64, (usize, Cow<'d, str>)>,
) -> usize {
    let imports: Vec<String> = imports.iter().map(|dll| dll.to_ascii_lowercase()).collect();
    let before = names.len();
    names.retain(|_, (index, name)| {
        !databases.get(*index).is_some_and(|database| database.linked_dynamically(&imports, name))
    });
    before - names.len()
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
    /// Names never given in an image that imports their library's DLL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dll_names: Vec<DllNames>,
}

impl HashRows {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.calls.is_empty()
            && self.ambiguous.is_empty()
            && self.ambiguous_calls.is_empty()
            && self.dll_names.iter().all(|list| list.names.is_empty())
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
        for names in &other.dll_names {
            merge_dll_names(&mut out.dll_names, names);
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
            dll_names: self.dll_names.clone(),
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

    /// Records that `names.names` are never given in an image importing any of `names.dlls` ([`DllNames`]).
    pub fn add_dll_names(&mut self, names: &DllNames) {
        merge_dll_names(&mut self.dll_names, names);
    }

    /// Whether `name` is one this database never gives in an image importing `imports` (lowercase DLL names).
    pub fn linked_dynamically(&self, imports: &[String], name: &str) -> bool {
        self.dll_names.iter().any(|list| {
            list.names.contains(name)
                && imports.iter().any(|dll| list.dlls.iter().any(|prefix| dll.starts_with(prefix.as_str())))
        })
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
            dll_names: self.dll_names.clone(),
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
        HashRows {
            entries: rows.entries.iter().filter(|(key, _)| masked(key)).map(|(k, v)| (k.clone(), v.clone())).collect(),
            calls: rows.calls.iter().filter(|(key, _)| calls(key)).map(|(k, v)| (k.clone(), v.clone())).collect(),
            ambiguous: rows.ambiguous.iter().filter(|key| masked(key)).cloned().collect(),
            ambiguous_calls: rows.ambiguous_calls.iter().filter(|key| calls(key)).cloned().collect(),
            // Not keys: adding them only stops names from answering in images importing their DLLs.
            dll_names: rows.dll_names.clone(),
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
        for names in &rows.dll_names {
            merge_dll_names(&mut self.dll_names, names);
        }
        Ok(())
    }

    /// Takes out `rows`, every key of which must be here as given: an error otherwise, with nothing changed.
    pub fn remove_hash_rows(&mut self, rows: &HashRows) -> Result<(), String> {
        let present = rows.entries.iter().all(|(key, name)| self.entries.get(key) == Some(name))
            && rows.calls.iter().all(|(key, name)| self.calls.get(key) == Some(name))
            && rows.ambiguous.iter().all(|key| self.ambiguous.contains(key))
            && rows.ambiguous_calls.iter().all(|key| self.ambiguous_calls.contains(key))
            && rows.dll_names.iter().all(|names| {
                self.dll_names.iter().any(|list| list.dlls == names.dlls && list.names.is_superset(&names.names))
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
        for names in &rows.dll_names {
            for list in self.dll_names.iter_mut().filter(|list| list.dlls == names.dlls) {
                list.names.retain(|name| !names.names.contains(name));
            }
        }
        self.dll_names.retain(|list| !list.names.is_empty());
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

    /// Names a library's DLL holds are dropped only in an image importing that DLL, only from the database that
    /// lists them, and survive saving, loading and the hash-row round trip.
    #[test]
    fn dll_names_drop_names_only_where_the_dll_is_imported() {
        let list = DllNames {
            dlls: BTreeSet::from(["ucrtbase".to_owned(), "api-ms-win-crt-".to_owned()]),
            names: BTreeSet::from(["__fpecode".to_owned()]),
        };
        let mut db = SignatureDb::empty_current(Arch::X86_64);
        db.add_hashes(&hashes(&body(1)), "one");
        db.add_dll_names(&list);
        let other = SignatureDb::empty_current(Arch::X86_64);
        let found = || {
            BTreeMap::from([
                (0x10, (0, Cow::Borrowed("__fpecode"))),
                (0x20, (0, Cow::Borrowed("one"))),
                (0x30, (1, Cow::Borrowed("__fpecode"))),
            ])
        };
        let databases = [&db, &other];
        let mut names = found();
        assert_eq!(
            drop_dynamically_linked(&databases, &["API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL".to_owned()], &mut names),
            1
        );
        assert_eq!(names.keys().copied().collect::<Vec<_>>(), [0x20, 0x30]);
        let mut names = found();
        assert_eq!(drop_dynamically_linked(&databases, &["kernel32.dll".to_owned()], &mut names), 0);

        let loaded = SignatureDb::from_gzip(&db.to_gzip().unwrap()).unwrap();
        assert!(loaded.linked_dynamically(&["ucrtbase.dll".to_owned()], "__fpecode"));
        let loaded = SignatureDb::from_json(&db.to_json()).unwrap();
        assert!(loaded.linked_dynamically(&["ucrtbase.dll".to_owned()], "__fpecode"));

        let rows = db.hash_rows();
        let mut base = SignatureDb::empty_current(Arch::X86_64);
        let before = base.to_json();
        base.insert_hash_rows(&base.absent_hash_rows(&rows)).unwrap();
        assert!(base.linked_dynamically(&["ucrtbase.dll".to_owned()], "__fpecode"));
        base.remove_hash_rows(&rows).unwrap();
        assert_eq!(base.to_json(), before);
        let upper = DllNames { dlls: BTreeSet::from(["UCRT".to_owned()]), ..list };
        assert_eq!(validate_dll_names(&[upper]), Err("invalid DLL name prefix"));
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
