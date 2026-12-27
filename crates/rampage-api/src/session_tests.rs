use super::*;

const MSP430: &[u8] = &[0x30, 0x41, 0x30, 0x41, 0x30, 0x41, 0x30, 0x41];

/// A file of its own directory, removed with it.
struct Owned(PathBuf);

impl Owned {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let directory = std::env::temp_dir().join(format!("rampage-session-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("code.bin"), bytes).unwrap();
        Self(directory)
    }

    fn path(&self) -> PathBuf {
        self.0.join("code.bin")
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request(value: serde_json::Value) -> crate::RawProjectRequest {
    serde_json::from_value(value).unwrap()
}

fn settle() {
    std::thread::sleep(SETTLED + std::time::Duration::from_millis(100));
}

/// A selector with `decode` decoded its input again on every call, only to find the project by the decoded bytes.
#[test]
fn a_selector_opened_before_is_found_without_reading_the_file() {
    let owned = Owned::new("selector", MSP430);
    let path = owned.path();
    let msp430 = request(serde_json::json!({ "profile": "msp430", "base_address": "0x4400" }));
    let session = Session::default();
    session.open_raw(&path, &msp430).unwrap();
    assert!(session.state.lock().unwrap().raw_selectors.is_empty(), "a file written just now may change unseen");
    settle();
    let first = session.open_raw(&path, &msp430).unwrap();
    // Under a key no bytes hash to, the project is found by its selector or not at all.
    let unread = |state: &mut State| {
        state.raw[0].0.1 = "unread".to_owned();
        state.raw_selectors[0].2.1 = "unread".to_owned();
    };
    unread(&mut session.state.lock().unwrap());
    assert!(Arc::ptr_eq(&first, &session.open_raw(&path, &msp430).unwrap()));
    // The same length in the same file, but other bytes: read again.
    std::fs::write(&path, [0x31; 8]).unwrap();
    let rewritten = session.open_raw(&path, &msp430).unwrap();
    assert_eq!(rewritten.binary.image_bytes(), [0x31; 8]);
    // Another selector over the same file is another interpretation.
    let moved = request(serde_json::json!({ "profile": "msp430", "base_address": "0x4800" }));
    assert!(!Arc::ptr_eq(&rewritten, &session.open_raw(&path, &moved).unwrap()));
}

#[cfg(unix)]
#[test]
fn a_symlink_has_no_stamp_of_its_target() {
    let owned = Owned::new("symlink", MSP430);
    let link = owned.0.join("link.bin");
    std::os::unix::fs::symlink(owned.path(), &link).unwrap();
    settle();
    assert!(raw_stamp(&owned.path()).is_some());
    assert!(raw_stamp(&link).is_none());
}

/// Reading a few bytes of a Cortex-M image does not wait for discovery, and once its project is open reads that one.
#[test]
fn a_raw_image_is_read_without_discovery_until_its_project_is_open() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware/raw-cortex-m.bin");
    let cortex = request(serde_json::json!({ "profile": "cortex-m", "base_address": "0x8000000" }));
    let session = Session::default();
    let image = session.open_raw_image(&path, &cortex).unwrap();
    assert!(session.state.lock().unwrap().raw.is_empty(), "no project was opened");
    assert!(Arc::ptr_eq(&image, &session.open_raw_image(&path, &cortex).unwrap()));
    let project = session.open_raw(&path, &cortex).unwrap();
    assert!(Arc::ptr_eq(&project, &session.open_raw_image(&path, &cortex).unwrap()));
    assert!(session.state.lock().unwrap().raw_images.is_empty());
}
