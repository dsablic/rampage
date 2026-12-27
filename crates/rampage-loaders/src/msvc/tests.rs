//! Malformed and hostile MSVC tables in hand-built x86 PE images: a data section at 0x401000 and a code section
//! of `ret` instructions after it.

use std::time::{Duration, Instant};

use rampage_arch::Arch;

use super::*;
use crate::pe_test_image::{IMAGE_BASE_32, SECTION_RVA, TestPe};

const DATA: u64 = IMAGE_BASE_32 + SECTION_RVA as u64;
const MAGIC: u32 = 0x1993_0520;

struct Image {
    data: Vec<u8>,
    code: Vec<u8>,
}

impl Image {
    fn new(data_len: usize, code_len: usize) -> Self {
        Self { data: vec![0; data_len], code: vec![0xc3; code_len] }
    }

    fn code_va(&self) -> u64 {
        IMAGE_BASE_32 + u64::from(self.pe().code_rva())
    }

    fn pe(&self) -> TestPe {
        let mut pe = TestPe::new(32, self.data.clone());
        pe.code = self.code.clone();
        pe
    }

    fn put(&mut self, va: u64, value: u32) {
        let at = (va - DATA) as usize;
        self.data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn bytes(&mut self, va: u64, bytes: &[u8]) {
        let at = (va - DATA) as usize;
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A type descriptor named `.H` (int) at `va`: vftable pointer, spare word, name.
    fn type_descriptor(&mut self, va: u64) {
        self.put(va, DATA as u32);
        self.bytes(va + 8, b".H\0");
    }

    /// An x86 FuncInfo at `va` with one unwind state and `try_count` try blocks at `try_map`.
    fn func_info(&mut self, va: u64, unwind: u64, try_count: u32, try_map: u64) {
        self.put(va, MAGIC);
        self.put(va + 4, 1);
        self.put(va + 8, unwind as u32);
        self.put(va + 12, try_count);
        self.put(va + 16, try_map as u32);
    }

    fn binary(&self) -> Binary {
        let binary = Binary::from_owned_native_bytes(self.pe().build(), Arch::X86).unwrap();
        assert!(binary.is_code(self.code_va()) && !binary.is_code(DATA));
        binary
    }
}

/// An unwind map entry for state 0 (to state -1, no action) and one try map entry whose `catches` handlers live
/// at `handlers`, each catching `int` into the first code byte.
fn shared_tables(image: &mut Image, unwind: u64, try_map: u64, try_count: u32, handlers: u64, catches: u32) {
    image.put(unwind, u32::MAX);
    let descriptor = DATA + 0x10;
    image.type_descriptor(descriptor);
    let code = image.code_va() as u32;
    for catch in 0..u64::from(catches) {
        let entry = handlers + catch * 16;
        image.put(entry + 4, descriptor as u32);
        image.put(entry + 12, code);
    }
    for index in 0..u64::from(try_count) {
        let entry = try_map + index * 20;
        image.put(entry + 12, catches);
        image.put(entry + 16, handlers as u32);
    }
}

#[test]
fn many_func_infos_sharing_one_huge_try_map_stop_at_the_budget() {
    // 4096 try blocks of 256 catches each, shared by 2000 FuncInfo records: about a million handlers per record.
    let (handlers, try_map, unwind, infos) = (DATA + 0x100, DATA + 0x1100, DATA + 0x80, DATA + 0x15100);
    let mut image = Image::new(0x15100 + 2000 * 36, 0x10);
    shared_tables(&mut image, unwind, try_map, 4096, handlers, 256);
    for index in 0..2000 {
        image.func_info(infos + index * 36, unwind, 4096, try_map);
    }
    let binary = image.binary();
    let started = Instant::now();
    let metadata = read(&binary);
    assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    assert!(metadata.budget_exhausted);
    assert!(metadata.exceptions.warnings.iter().any(|warning| warning.contains("budget exhausted")));
    let retained: usize = metadata
        .exceptions
        .functions
        .iter()
        .flat_map(|function| &function.try_blocks)
        .map(|block| block.catches.len())
        .sum();
    assert!(retained <= (RETAIN_BUDGET / CATCH_BYTES) as usize, "{retained}");
    // The load-time copy is bounded the same way and does not fail the load.
    assert!(binary.msvc_metadata().unwrap().budget_exhausted);
}

#[test]
fn a_small_budget_bounds_work_on_shared_tables() {
    let (handlers, try_map, unwind, infos) = (DATA + 0x100, DATA + 0x200, DATA + 0x80, DATA + 0x400);
    let mut image = Image::new(0x400 + 64 * 36, 0x10);
    shared_tables(&mut image, unwind, try_map, 4, handlers, 8);
    for index in 0..64 {
        image.func_info(infos + index * 36, unwind, 4, try_map);
    }
    let binary = image.binary();
    let full = read(&binary);
    assert!(!full.budget_exhausted);
    assert_eq!(full.exceptions.functions.len(), 64);
    assert!(full.exceptions.functions.iter().all(|function| function.try_blocks.len() == 4));
    let starved = read_with_budget(&binary, 500, RETAIN_BUDGET);
    assert!(starved.budget_exhausted);
    assert!(starved.exceptions.functions.len() < 64);
}

#[test]
fn truncated_huge_and_segment_crossing_tables_are_rejected_without_panicking() {
    let (handlers, try_map, unwind) = (DATA + 0x100, DATA + 0x200, DATA + 0x80);
    let mut image = Image::new(0x1000, 0x10);
    shared_tables(&mut image, unwind, try_map, 1, handlers, 1);
    image.func_info(DATA + 0x300, unwind, 1, try_map);
    // Huge counts.
    image.func_info(DATA + 0x340, unwind, u32::MAX, try_map);
    image.put(DATA + 0x384, u32::MAX);
    image.put(DATA + 0x380, MAGIC);
    // A try map that runs off the end of the data section.
    image.func_info(DATA + 0x3c0, unwind, 8, DATA + 0xff0);
    // A handler array that crosses the section end.
    image.put(DATA + 0xf00 + 12, 8);
    image.put(DATA + 0xf00 + 16, (DATA + 0xff8) as u32);
    image.func_info(DATA + 0x400, unwind, 1, DATA + 0xf00);
    // A FuncInfo whose tables point at unmapped and wrapping addresses.
    image.func_info(DATA + 0x440, 0xffff_fff0, 1, 0xffff_fffc);
    let binary = image.binary();
    let report = &read(&binary).exceptions;
    let tables: Vec<u64> = report.functions.iter().map(|function| function.table).collect();
    assert_eq!(tables, [DATA + 0x300]);
}

#[test]
fn func_info_magic_in_unrelated_data_yields_nothing() {
    let mut image = Image::new(0x1000, 0x10);
    for index in 0..0x400 {
        // Every word is the version stamp, so each candidate's pointers are the stamp too: unmapped.
        image.put(DATA + index * 4, MAGIC);
    }
    let metadata = read(&image.binary());
    assert!(metadata.exceptions.functions.is_empty() && metadata.exceptions.throws.is_empty());
    assert!(metadata.vftables.is_empty() && !metadata.budget_exhausted);
}

#[test]
fn x86_handler_thunk_starts_at_the_registration_nearest_its_load() {
    let (handlers, try_map, unwind, info) = (DATA + 0x100, DATA + 0x200, DATA + 0x80, DATA + 0x300);
    let mut image = Image::new(0x1000, 0x80);
    shared_tables(&mut image, unwind, try_map, 1, handlers, 1);
    image.func_info(info, unwind, 1, try_map);
    let code = image.code_va();
    let thunk = code + 0x40;
    // The thunk: `mov eax, FuncInfo; jmp rel8`.
    image.code[0x40] = 0xb8;
    image.code[0x41..0x45].copy_from_slice(&(info as u32).to_le_bytes());
    image.code[0x45..0x47].copy_from_slice(&[0xeb, 0x00]);
    // The real registration, `push thunk`, and a stray `push` of an address 0x30 bytes before it.
    image.code[0x10] = 0x68;
    image.code[0x11..0x15].copy_from_slice(&(thunk as u32).to_le_bytes());
    image.code[0x20] = 0x68;
    image.code[0x21..0x25].copy_from_slice(&((thunk - 0x30) as u32).to_le_bytes());
    let metadata = read(&image.binary());
    let function = &metadata.exceptions.functions[0];
    assert_eq!(function.handler, Some(thunk));
    assert_eq!(function.registrations, [code + 0x10, code + 0x20]);
}

/// A compressed `__CxxFrameHandler4` integer, encoded independently of the reader: the low bits give the length.
fn compressed(value: u32) -> Vec<u8> {
    let encode = |shifted: u32, length: usize| shifted.to_le_bytes()[..length].to_vec();
    match value {
        0..0x80 => encode(value << 1, 1),
        0x80..0x4000 => encode((value << 2) | 1, 2),
        0x4000..0x20_0000 => encode((value << 3) | 3, 3),
        0x20_0000..0x1000_0000 => encode((value << 4) | 7, 4),
        _ => [&[0x0f][..], &value.to_le_bytes()].concat(),
    }
}

/// An x64 image: a data section at [`DATA64`] (`.pdata` first, then whatever the test writes) and `ret`s after it.
struct Image64 {
    data: Vec<u8>,
    code: Vec<u8>,
    /// (start, end, unwind info) RVAs of the exception directory.
    pdata: Vec<(u32, u32, u32)>,
    /// Where the next written table goes.
    next: u64,
}

const DATA64: u64 = crate::pe_test_image::IMAGE_BASE_64 + SECTION_RVA as u64;
const PDATA_SLOTS: u64 = 16;

impl Image64 {
    fn new() -> Self {
        Self { data: vec![0; 0x800], code: vec![0xc3; 0x400], pdata: Vec::new(), next: DATA64 + PDATA_SLOTS * 12 }
    }

    fn pe(&self) -> TestPe {
        let mut pe = TestPe::new(64, self.data.clone()).directory(3, SECTION_RVA, (self.pdata.len() * 12) as u32);
        pe.code = self.code.clone();
        pe
    }

    fn code_va(&self) -> u64 {
        crate::pe_test_image::IMAGE_BASE_64 + u64::from(self.pe().code_rva())
    }

    fn rva(va: u64) -> u32 {
        (va - crate::pe_test_image::IMAGE_BASE_64) as u32
    }

    /// Writes `bytes` at the next free data address and returns that address.
    fn write(&mut self, bytes: &[u8]) -> u64 {
        let va = self.next;
        let at = (va - DATA64) as usize;
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
        self.next += bytes.len().div_ceil(4) as u64 * 4;
        va
    }

    /// An unwind range `start..end` (code offsets) whose language handler at code offset `handler` gets `table`.
    fn range(&mut self, start: u64, end: u64, handler: u64, table: u64) {
        let code = self.code_va();
        let mut info = vec![0x09, 0, 0, 0];
        info.extend(Self::rva(code + handler).to_le_bytes());
        info.extend(Self::rva(table).to_le_bytes());
        let info = self.write(&info);
        self.pdata.push((Self::rva(code + start), Self::rva(code + end), Self::rva(info)));
        let at = (self.pdata.len() - 1) * 12;
        let (begin, end, unwind) = *self.pdata.last().unwrap();
        for (offset, value) in [(0, begin), (4, end), (8, unwind)] {
            self.data[at + offset..at + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    fn binary(&self) -> Binary {
        Binary::from_owned_native_bytes(self.pe().build(), Arch::X86_64).unwrap()
    }
}

/// The unwind map of `entries` (to state, type, action code offset, object) in FH4's encoding: each entry gives the
/// byte distance back to its target's entry, past the first entry for -1.
fn fh4_unwind_map(image: &mut Image64, entries: &[(i32, u32, u64, Option<u32>)]) -> u64 {
    let code = image.code_va();
    let mut bytes = compressed(entries.len() as u32);
    let mut starts = Vec::new();
    for &(to_state, kind, action, object) in entries {
        let start = bytes.len();
        starts.push(start);
        let back = if to_state < 0 { start - starts[0] + 1 } else { start - starts[to_state as usize] };
        bytes.extend(compressed(((back as u32) << 2) | kind));
        if kind != 0 {
            bytes.extend(Image64::rva(code + action).to_le_bytes());
        }
        if let Some(object) = object {
            bytes.extend(compressed(object));
        }
    }
    image.write(&bytes)
}

/// A function at code 0..0x40 with a try block over state 1, whose `catch (const int &)` funclet at 0x40..0x50 has
/// its own range and catch-flagged table; state 0 destroys an object at frame offset 0x1234 (destructor at 0x80),
/// state 1 a pointed-to one (offset 0x123456, destructor at 0x90), state 2 runs a leaf cleanup funclet at 0x60 with no
/// range. The handler at 0x100 is unnamed, as a statically linked `__CxxFrameHandler4` is.
fn fh4_image(header_bits: u8) -> Image64 {
    let mut image = Image64::new();
    let code = image.code_va();
    let unwind =
        fh4_unwind_map(&mut image, &[(-1, 1, 0x80, Some(0x1234)), (0, 2, 0x90, Some(0x12_3456)), (1, 3, 0x60, None)]);
    let mut descriptor = vec![0; 16];
    descriptor[..8].copy_from_slice(&DATA64.to_le_bytes());
    descriptor.extend(b".H\0");
    let descriptor = image.write(&descriptor);
    let mut handlers = compressed(1);
    // Adjectives, type and one function-relative continuation.
    handlers.push(0x13);
    handlers.extend(compressed(0x1_0008));
    handlers.extend(Image64::rva(descriptor).to_le_bytes());
    handlers.extend(Image64::rva(code + 0x40).to_le_bytes());
    handlers.extend(compressed(0x30));
    let handlers = image.write(&handlers);
    let mut tries = compressed(1);
    for value in [1, 1, 2] {
        tries.extend(compressed(value));
    }
    tries.extend(Image64::rva(handlers).to_le_bytes());
    let tries = image.write(&tries);
    // State -1 from 0, 1 from 0x10, 0 from 0x20, 2 from 0x30.
    let mut ips = compressed(4);
    for (delta, state) in [(0, 0), (0x10, 2), (0x10, 1), (0x10, 3)] {
        ips.extend(compressed(delta));
        ips.extend(compressed(state));
    }
    let ips = image.write(&ips);
    let empty = image.write(&compressed(0));
    let table = |catch: bool, ip: u64| {
        let mut bytes = vec![0x38 | header_bits | u8::from(catch)];
        bytes.extend(Image64::rva(unwind).to_le_bytes());
        bytes.extend(Image64::rva(tries).to_le_bytes());
        bytes.extend(Image64::rva(ip).to_le_bytes());
        if catch {
            bytes.extend(compressed(0x40));
        }
        bytes
    };
    let parent = image.write(&table(false, ips));
    let funclet = image.write(&table(true, empty));
    image.range(0, 0x40, 0x100, parent);
    image.range(0x40, 0x50, 0x100, funclet);
    image
}

#[test]
fn fh4_tables_decode_with_destructors_funclets_and_typed_catches() {
    let image = fh4_image(0);
    let code = image.code_va();
    let report = read(&image.binary()).exceptions;
    assert_eq!(report.undecoded_handlers, 0, "{:?}", report.warnings);
    let [function] = report.functions.as_slice() else { panic!("{:#?}", report.functions) };
    assert_eq!(function.kind, "cxx_frame_handler4");
    assert_eq!(
        (function.function, function.function_end),
        (Some(code), Some(code + 0x40)),
        "the parent, not the funclet"
    );
    assert_eq!(function.max_state, 3);
    let unwind: Vec<_> = function
        .unwind
        .iter()
        .map(|entry| (entry.state, entry.to_state, entry.action, entry.kind, entry.object))
        .collect();
    assert_eq!(
        unwind,
        vec![
            (0, -1, Some(code + 0x80), Some("destructor"), Some(0x1234)),
            (1, 0, Some(code + 0x90), Some("destructor_via_pointer"), Some(0x12_3456)),
            (2, 1, Some(code + 0x60), Some("funclet"), None),
        ]
    );
    let [block] = function.try_blocks.as_slice() else { panic!() };
    assert_eq!((block.try_low, block.try_high, block.catch_high), (1, 1, 2));
    assert_eq!(block.ranges, vec![AddressRange { start: code + 0x10, end: code + 0x20 }]);
    let [catch] = block.catches.as_slice() else { panic!() };
    assert_eq!((catch.adjectives, catch.mangled.as_deref(), catch.handler), (0x1_0008, Some(".H"), code + 0x40));
    let funclets: BTreeSet<u64> = function.funclets().collect();
    assert!(funclets.contains(&(code + 0x60)) && funclets.contains(&(code + 0x40)), "leaf cleanup and catch funclet");
}

#[test]
fn an_unnamed_handler_is_fh4_only_when_every_table_it_names_decodes() {
    // The reserved header bit: no table decodes, so nothing is read as FH4.
    let report = read(&fh4_image(0x80).binary()).exceptions;
    assert!(report.functions.is_empty(), "{:#?}", report.functions);
    assert_eq!(report.undecoded_handlers, 2);
    // One more range of the same handler whose data is not a table (a cookie offset, as `__GSHandlerCheck` has):
    // the handler's other tables are not trusted either.
    let mut image = fh4_image(0);
    let cookie = image.write(&[0x48, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    image.range(0x200, 0x240, 0x100, cookie);
    let report = read(&image.binary()).exceptions;
    assert!(report.functions.is_empty(), "{:#?}", report.functions);
    assert_eq!(report.undecoded_handlers, 3);
}

#[test]
fn an_fh4_unwind_map_that_does_not_go_back_is_rejected() {
    let mut image = fh4_image(0);
    // State 0 unwinding to itself: a loop the runtime would never leave.
    let looping = fh4_unwind_map(&mut image, &[(0, 1, 0x80, Some(8))]);
    let mut table = vec![0x08];
    table.extend(Image64::rva(looping).to_le_bytes());
    let ips = image.write(&compressed(0));
    table.extend(Image64::rva(ips).to_le_bytes());
    let table = image.write(&table);
    image.range(0x200, 0x240, 0x100, table);
    let report = read(&image.binary()).exceptions;
    assert_eq!(report.functions.len(), 1, "the good function only: {:#?}", report.functions);
    assert_eq!(report.undecoded_handlers, 1);
}

#[test]
fn compressed_integers_round_trip_every_length() {
    for value in [0, 0x7f, 0x80, 0x3fff, 0x4000, 0x1f_ffff, 0x20_0000, 0x0fff_ffff, 0x1000_0000, u32::MAX] {
        let mut image = Image64::new();
        let at = image.write(&compressed(value));
        let binary = image.binary();
        let reader = Reader::new(&binary, WORK_BUDGET, RETAIN_BUDGET).unwrap();
        assert_eq!(fh4::compressed_at(&reader, at), Some((value, at + compressed(value).len() as u64)), "{value:#x}");
    }
}

#[test]
fn separated_code_bbt_flags_rva_continuations_and_a_null_ip_map_decode() {
    let mut image = Image64::new();
    let code = image.code_va();
    let unwind = fh4_unwind_map(&mut image, &[(-1, 1, 0x80, Some(8)), (0, 0, 0, None)]);
    let mut handlers = compressed(1);
    // Catch-all with a catch object and two RVA continuations.
    handlers.push(0x2c);
    handlers.extend(compressed(0x30));
    handlers.extend(Image64::rva(code + 0x40).to_le_bytes());
    handlers.extend(Image64::rva(code + 0x18).to_le_bytes());
    handlers.extend(Image64::rva(code + 0x1c).to_le_bytes());
    let handlers = image.write(&handlers);
    let mut tries = compressed(1);
    tries.extend([0, 0, 1].iter().flat_map(|&value| compressed(value)));
    tries.extend(Image64::rva(handlers).to_le_bytes());
    let tries = image.write(&tries);
    // Separated: the segment map's entry for 0x00 gives state 0 from 0x08; a later entry for the same segment is
    // ignored, as the runtime ignores it.
    let mut ips = compressed(2);
    ips.extend([8, 1, 8, 0].iter().flat_map(|&value| compressed(value)));
    let ips = image.write(&ips);
    let mut segments = compressed(2);
    segments.extend(Image64::rva(code).to_le_bytes());
    segments.extend(Image64::rva(ips).to_le_bytes());
    segments.extend(Image64::rva(code).to_le_bytes());
    segments.extend(0u32.to_le_bytes());
    let segments = image.write(&segments);
    let mut table = vec![0x08 | 0x10 | 0x04 | 0x02];
    table.extend(compressed(0x1234));
    table.extend(Image64::rva(unwind).to_le_bytes());
    table.extend(Image64::rva(tries).to_le_bytes());
    table.extend(Image64::rva(segments).to_le_bytes());
    let table = image.write(&table);
    image.range(0, 0x40, 0x100, table);
    // The catch funclet: same maps, a null IP map.
    let mut funclet = vec![0x08 | 0x10 | 0x01];
    funclet.extend(Image64::rva(unwind).to_le_bytes());
    funclet.extend(Image64::rva(tries).to_le_bytes());
    funclet.extend(0u32.to_le_bytes());
    funclet.extend(compressed(0x20));
    let funclet = image.write(&funclet);
    image.range(0x40, 0x50, 0x100, funclet);
    let report = read(&image.binary()).exceptions;
    assert_eq!(report.undecoded_handlers, 0, "{:?}", report.warnings);
    let [function] = report.functions.as_slice() else { panic!("{:#?}", report.functions) };
    assert_eq!(function.function, Some(code));
    let [block] = function.try_blocks.as_slice() else { panic!() };
    assert_eq!(block.ranges, vec![AddressRange { start: code + 8, end: code + 0x10 }]);
    let [catch] = block.catches.as_slice() else { panic!() };
    assert_eq!((catch.mangled.as_deref(), catch.handler), (None, code + 0x40));
}

#[test]
fn an_ip_map_state_past_the_unwind_map_rejects_the_function() {
    let mut image = Image64::new();
    let unwind = fh4_unwind_map(&mut image, &[(-1, 1, 0x80, Some(8))]);
    let mut ips = compressed(1);
    ips.extend([0, 3].iter().flat_map(|&value| compressed(value)));
    let ips = image.write(&ips);
    let mut table = vec![0x08];
    table.extend(Image64::rva(unwind).to_le_bytes());
    table.extend(Image64::rva(ips).to_le_bytes());
    let table = image.write(&table);
    let mut binary_image = image;
    binary_image.range(0, 0x40, 0x100, table);
    let report = read(&binary_image.binary()).exceptions;
    assert!(report.functions.is_empty(), "{:#?}", report.functions);
    assert_eq!(report.undecoded_handlers, 1);
}

/// Writes `bytes` into the code at `at`.
fn code(image: &mut Image, at: usize, bytes: &[&[u8]]) {
    let bytes = bytes.concat();
    image.code[at..at + bytes.len()].copy_from_slice(&bytes);
}

/// The records of an x86 scope table: (enclosing level, filter, handler), code as offsets with 0 for no filter.
fn records(image: &mut Image, va: u64, records: &[(i32, u32, u32)]) {
    let base = image.code_va() as u32;
    for (index, &(enclosing, filter, handler)) in records.iter().enumerate() {
        let entry = va + index as u64 * 12;
        image.put(entry, enclosing as u32);
        image.put(entry + 4, if filter == 0 { 0 } else { base + filter });
        image.put(entry + 8, base + handler);
    }
}

/// `cl.exe` output: a function that registers `_except_handler4` itself (its table at +0x10), and two that go through
/// a shared prologue helper at code 0x80 (tables at +0x100, reached by a `jmp`, and +0x118, called directly).
fn cl_image() -> Image {
    let mut image = Image::new(0x400, 0x200);
    let base = image.code_va() as u32;
    let handler = (base + 0x180).to_le_bytes();
    let table = |offset: u32| (DATA as u32 + offset).to_le_bytes();
    let fs_zero = [0u8; 4];
    // push ebp; mov ebp, esp; push -2; push table; push handler; mov eax, fs:[0]; push eax
    let inline: &[&[u8]] =
        &[&[0x55, 0x8b, 0xec, 0x6a, 0xfe, 0x68], &table(0x10), &[0x68], &handler, &[0x64, 0xa1], &fs_zero, &[0x50]];
    code(&mut image, 0, inline);
    // The helper: push handler; push fs:[0]; mov eax, [esp+0x10]; mov [esp+0x10], ebp; lea ebp, [esp+0x10]
    let frame = [0x8b, 0x44, 0x24, 0x10, 0x89, 0x6c, 0x24, 0x10, 0x8d, 0x6c, 0x24, 0x10];
    code(&mut image, 0x80, &[&[0x68], &handler, &[0x64, 0xff, 0x35], &fs_zero, &frame]);
    // An incremental-linking thunk to the helper: jmp 0x80 at 0xc0.
    code(&mut image, 0xc0, &[&[0xe9], &(0x80i32 - 0xc5).to_le_bytes()]);
    // push 0x10; push table; call the helper: at 0x40 through the thunk, at 0x60 directly.
    code(&mut image, 0x40, &[&[0x6a, 0x10, 0x68], &table(0x100), &[0xe8], &(0xc0i32 - 0x4c).to_le_bytes()]);
    code(&mut image, 0x60, &[&[0x6a, 0x10, 0x68], &table(0x118), &[0xe8], &(0x80i32 - 0x6c).to_le_bytes()]);
    // `_except_handler4`: no /GS cookie (-2), the record's cookie at -0x1c; then the records.
    for (offset, value) in [(0x10, -2), (0x14, 0), (0x18, -0x1c), (0x1c, 0)] {
        image.put(DATA + offset, value as u32);
    }
    records(&mut image, DATA + 0x20, &[(-2, 0x140, 0x148), (0, 0, 0x150), (1, 0x158, 0x15c)]);
    // Filters: `mov eax, 1; ret` at 0x140, and at 0x158 code that is no constant.
    code(&mut image, 0x140, &[&[0xb8, 1, 0, 0, 0, 0xc3]]);
    // `_except_handler3` tables, one right behind the other: only the next table's address ends the first.
    records(&mut image, DATA + 0x100, &[(-1, 0x160, 0x164), (0, 0, 0x168)]);
    records(&mut image, DATA + 0x118, &[(-1, 0, 0x16c)]);
    image
}

#[test]
fn cl_exe_scope_tables_are_found_by_their_pushes_and_through_the_prologue_helper() {
    let image = cl_image();
    let code = image.code_va();
    let binary = image.binary();
    let report = read(&binary).exceptions;
    assert_eq!(report.undecoded_handlers, 0);
    let found: Vec<_> = report
        .functions
        .iter()
        .map(|function| (function.kind, function.table - DATA, function.registrations.clone(), function.handler))
        .collect();
    let handler = Some(code + 0x180);
    assert_eq!(
        found,
        [
            ("except_handler4", 0x10, vec![code + 5], handler),
            ("except_handler3", 0x100, vec![code + 0x42], handler),
            ("except_handler3", 0x118, vec![code + 0x62], handler),
        ]
    );
    let scopes = |index: usize| -> Vec<_> {
        let scopes = report.functions[index].scopes.iter();
        scopes
            .map(|scope| (scope.level, scope.enclosing, scope.kind, scope.funclet, scope.target))
            .map(|(level, enclosing, kind, funclet, target)| {
                (level.unwrap(), enclosing, kind, funclet.unwrap() - code, target.map(|target| target - code))
            })
            .collect()
    };
    assert_eq!(
        scopes(0),
        [
            (0, None, "except_always", 0x140, Some(0x148)),
            (1, Some(0), "finally", 0x150, None),
            (2, Some(1), "except", 0x158, Some(0x15c)),
        ]
    );
    assert_eq!(scopes(1), [(0, None, "except", 0x160, Some(0x164)), (1, Some(0), "finally", 0x168, None)]);
    assert_eq!(scopes(2), [(0, None, "finally", 0x16c, None)]);
    // Filters and `__finally` blocks are reached through the tables only.
    for start in [0x140, 0x150, 0x158, 0x160, 0x168, 0x16c, 0x180] {
        assert!(binary.function_starts.binary_search(&(code + start)).is_ok(), "{start:#x}");
    }
}

#[test]
fn an_x86_scope_table_that_does_not_validate_is_counted_not_reported() {
    let mut image = cl_image();
    // The first record of the inline function's table encloses itself, and so does that of the second.
    image.put(DATA + 0x20, 0);
    image.put(DATA + 0x100, 0);
    let report = read(&image.binary()).exceptions;
    let tables: Vec<u64> = report.functions.iter().map(|function| function.table - DATA).collect();
    assert_eq!((tables, report.undecoded_handlers), (vec![0x118], 2));
    // Every budget ends the read without a panic.
    for work in 0..200 {
        read_with_budget(&cl_image().binary(), work, RETAIN_BUDGET);
    }
}

/// The scope table of (begin, end, handler, target) code offsets; handler 0 is `EXCEPTION_EXECUTE_HANDLER`.
fn scope_words(image: &Image64, scopes: &[(u64, u64, u64, u64)]) -> Vec<u32> {
    let code = image.code_va();
    let rva = |offset: u64| if offset == 0 { 0 } else { Image64::rva(code + offset) };
    let mut words = vec![scopes.len() as u32];
    for &(begin, end, handler, target) in scopes {
        let handler = if handler == 0 { 1 } else { rva(handler) };
        words.extend([Image64::rva(code + begin), Image64::rva(code + end), handler, rva(target)]);
    }
    words
}

/// An unwind range whose handler data is `words` themselves, as a scope table is.
fn inline_range(image: &mut Image64, start: u64, end: u64, handler: u64, words: &[u32]) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    // `range` writes one word of data after the handler: the scope count. The rest follows it.
    let count = crate::pe_test_image::IMAGE_BASE_64 + u64::from(words[0]);
    image.range(start, end, handler, count);
    image.write(&bytes[4..]);
}

#[test]
fn an_unnamed_c_specific_handler_is_read_when_all_its_scopes_lie_in_their_ranges() {
    let mut image = Image64::new();
    let code = image.code_va();
    let first = scope_words(&image, &[(0x10, 0x20, 0, 0x30), (0x10, 0x20, 0x80, 0)]);
    let second = scope_words(&image, &[(0x210, 0x240, 0x90, 0x220)]);
    inline_range(&mut image, 0, 0x40, 0x100, &first);
    inline_range(&mut image, 0x200, 0x240, 0x100, &second);
    let report = read(&image.binary()).exceptions;
    assert_eq!(report.undecoded_handlers, 0, "{:#?}", report.functions);
    let found: Vec<_> = report
        .functions
        .iter()
        .map(|function| (function.function.unwrap() - code, function.kind, function.handler_import.is_none()))
        .collect();
    assert_eq!(found, [(0, "c_specific_handler", true), (0x200, "c_specific_handler", true)]);
    let kinds: Vec<_> = report.functions[0].scopes.iter().map(|scope| (scope.kind, scope.funclet)).collect();
    assert_eq!(kinds, [("except_always", None), ("finally", Some(code + 0x80))]);
    // One range whose table names code outside it: the handler is some other one.
    let outside = scope_words(&image, &[(0x10, 0x20, 0x80, 0)]);
    inline_range(&mut image, 0x300, 0x340, 0x100, &outside);
    let report = read(&image.binary()).exceptions;
    assert!(report.functions.is_empty(), "{:#?}", report.functions);
    assert_eq!(report.undecoded_handlers, 3);
}

#[test]
fn a_noexcept_functions_empty_func_info_is_read_as_nothing_to_report() {
    let mut image = Image64::new();
    let code = image.code_va();
    // One IP map entry in state 0, which the empty unwind map does not describe.
    let ips: Vec<u8> = [Image64::rva(code + 8), 0].iter().flat_map(|word| word.to_le_bytes()).collect();
    let ips = Image64::rva(image.write(&ips));
    let info: Vec<u8> = [0x1993_0522, 0, 0, 0, 0, 1, ips, 0, 0, 5].iter().flat_map(|word| word.to_le_bytes()).collect();
    let info = image.write(&info);
    image.range(0, 0x40, 0x100, info);
    let report = read(&image.binary()).exceptions;
    assert_eq!((report.functions.len(), report.undecoded_handlers), (0, 0));
}

#[test]
fn arm64_unwind_records_give_length_fragment_and_handler() {
    let record = |words: &[u32]| {
        unwind::arm64_record(0x1000, |at| words.get((at - 0x1000) as usize / 4).copied())
            .map(|record| (record.length, record.fragment, record.handler_field))
    };
    let handler = 1 << 20;
    // 0x40 bytes, two epilogue scopes, one word of codes, then the handler.
    let two_epilogues = 0x10 | handler | (2 << 22) | (1 << 27);
    assert_eq!(record(&[two_epilogues, 0, 0, 0xe4, 0, 0]), Some((0x40, false, Some(0x1010))));
    // A packed epilogue has no scope: the count is an index into the codes.
    let packed = 0x10 | handler | (1 << 21) | (2 << 22) | (1 << 27);
    assert_eq!(record(&[packed, 0xe4, 0, 0]), Some((0x40, false, Some(0x1008))));
    // Both counts zero: the next word holds them (one epilogue, 33 code words).
    assert_eq!(record(&[0x10 | handler, 1 | (33 << 16), 0, 0xe4]), Some((0x40, false, Some(0x1000 + 12 + 33 * 4))));
    // `end_c` first: a piece split from its function. No handler.
    assert_eq!(record(&[0x10 | (1 << 21) | (1 << 27), 0xe3e4_81e5]), Some((0x40, true, None)));
    // An unknown version, and a record cut short.
    assert_eq!(record(&[0x10 | (1 << 18) | (1 << 27), 0xe4]), None);
    assert_eq!(record(&[0x10 | handler]), None);
}

#[test]
fn arm64_import_thunks_name_their_slot() {
    // adrp x16, +1 page; ldr x16, [x16, #0xab8]; br x16
    let words = |words: [u32; 3]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
    let thunk = words([0xb000_0010, 0xf945_5e10, 0xd61f_0200]);
    assert_eq!(arm64_thunk_slot(0x1_4000_1ef0, &thunk), Some(0x1_4000_2ab8));
    // A page before the thunk's.
    assert_eq!(arm64_thunk_slot(0x1_4000_1ef0, &words([0xf0ff_fff0, 0xf945_5e10, 0xd61f_0200])), Some(0x1_4000_0ab8));
    // Another register branched to, and too few bytes.
    assert_eq!(arm64_thunk_slot(0x1_4000_1ef0, &words([0xb000_0010, 0xf945_5e10, 0xd61f_0220])), None);
    assert_eq!(arm64_thunk_slot(0x1_4000_1ef0, &thunk[..8]), None);
}
