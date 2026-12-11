use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Flush a uniquely created sibling before publication. A hard-link publication is one
/// atomic absent-name operation: it cannot replace a file that won after the pre-check.
/// No fallback to rename-over-existing or in-place write is permitted.
pub(super) fn publish(
    path: &Path,
    bytes: &[u8],
    create: impl Fn(&Path) -> io::Result<File>,
) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no policy parent"))?;
    for _ in 0..16 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!("policy-recovery-{}-{n}.tmp", std::process::id()));
        let mut file = match create(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let cleanup = Temp(tmp);
        // Close the file before cleanup even if writing/flushing failed (no sharing).
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        written?;
        return fs::hard_link(&cleanup.0, path);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no fresh policy staging name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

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

    fn create(path: &Path) -> io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }

    #[test]
    fn synced_publish_does_not_overwrite_a_racing_canonical_policy() {
        let dir = temp();
        let path = dir.0.join("protection.json");
        let result = publish(&path, b"selected", |tmp| {
            fs::write(&path, b"existing")?;
            create(tmp)
        });
        assert!(result.is_err());
        assert_eq!(fs::read(path).unwrap(), b"existing");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn publication_commits_exact_payload_and_cleans_staging() {
        let dir = temp();
        let path = dir.0.join("protection.json");
        publish(&path, b"selected", create).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"selected");

        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}
