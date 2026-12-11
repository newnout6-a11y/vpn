use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp() -> Temp {
    static N: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "vpnte-recovery-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    Temp(path)
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn existing_malformed_or_wrong_type_is_not_missing() {
    let dir = temp();
    let path = dir.0.join("protection.json");
    fs::write(&path, b"invalid").unwrap();
    assert!(must_be_missing(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"invalid");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(must_be_missing(&path).is_err());
    assert!(must_be_missing(&path.join("not-there").join("policy")).is_err());
}
