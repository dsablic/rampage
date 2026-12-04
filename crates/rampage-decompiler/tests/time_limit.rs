use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, DecompilerOptions, MemoryRegion, Platform, with_time_limit};

#[test]
fn a_decompilation_past_its_time_limit_fails_and_the_engine_still_decompiles() {
    // 0x1000: return its argument. 0x1010: 500 tests and branches, far more than a millisecond's analysis.
    let mut bytes = vec![0x89, 0xf8, 0xc3];
    bytes.resize(0x10, 0xcc);
    for _ in 0..500 {
        bytes.extend_from_slice(&[0x40, 0xf6, 0xc7, 0x01, 0x74, 0x02, 0xff, 0xc0]);
    }
    bytes.push(0xc3);
    let mut engine = Decompiler::open_with_options(
        Arch::X86_64,
        false,
        &[MemoryRegion {
            base: 0x1000,
            bytes: &bytes,
            size: bytes.len() as u64,
            readable: true,
            writable: false,
            executable: true,
        }],
        &DecompilerOptions { platform: Platform::Default, compiler: None, arm_be8: false },
    )
    .unwrap();
    let limited = with_time_limit(std::time::Duration::from_millis(1), || engine.decompile(0x1010, "branchy", false));
    let error = limited.expect_err("past the limit").to_string();
    assert!(error.contains("Decompilation time limit passed"), "{error}");
    // The limit ends with the scope, and the engine recovers.
    let code = engine.decompile(0x1000, "fixture", false).expect("decompiles after a limited failure");
    assert!(code.contains("return"), "{code}");
}
