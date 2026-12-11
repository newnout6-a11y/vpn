//! Filesystem half of fresh policy publication. Production supplies an admin-owned temp file.
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::path::Path;

/// Run only before the first installer change. Failure to inspect is not evidence for
/// either a first install or an upgrade, and must leave the previous service/data alone.
pub(super) fn before_changes<T>(
    mut observe: impl FnMut() -> io::Result<T>,
    mut wait: impl FnMut(std::time::Duration),
) -> io::Result<T> {
    let mut delays = [50, 150, 400, 800].into_iter();
    loop {
        match observe() {
            Ok(verified) => return Ok(verified),
            Err(error) => match delays.next() {
                Some(ms) => wait(std::time::Duration::from_millis(ms)),
                None => return Err(error),
            },
        }
    }
}

fn is_plain_dir(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reparse points include junctions and mount points, not just symbolic links.
        const REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & REPARSE_POINT != 0 {
            return false;
        }
    }
    meta.file_type().is_dir()
}

pub(super) fn plain_parents(path: &Path) -> io::Result<bool> {
    if !path.is_absolute() {
        return Ok(false);
    }
    for dir in path.ancestors().skip(1) {
        if !is_plain_dir(&fs::symlink_metadata(dir)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn absent(path: &Path) -> io::Result<bool> {
    if !plain_parents(path)? {
        return Ok(false);
    }
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

pub(super) fn plain(path: &Path) -> io::Result<bool> {
    Ok(plain_parents(path)? && is_plain_dir(&fs::symlink_metadata(path)?))
}

/// The temp is a private sibling created exclusively by this attempt. Flush the complete JSON
/// first, then create the final directory entry atomically without replacing any existing entry.
/// No in-place fallback if the volume does not support hard links.
pub(super) fn publish(
    path: &Path,
    bytes: &[u8],
    create_temp: impl FnOnce(&Path) -> io::Result<File>,
    confirm: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    if !absent(path)? {
        return Ok(false);
    }
    let temp = path.with_extension("fresh.tmp");
    let mut file = create_temp(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if !confirm()? {
            return Ok(false);
        }
        fs::hard_link(&temp, path)?;
        Ok(true)
    })();
    // Cleanup by this attempt only. Failure to unlink cannot invalidate a finished publication;
    // neither this sibling nor its bytes are input to policy recovery.
    let _ = fs::remove_file(temp);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "vpnte-fresh-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
        fn policy(&self) -> std::path::PathBuf {
            self.0.join("protection.json")
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp(path: &Path) -> io::Result<File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
    const OFF: &[u8] = br#"{"level":"off"}"#;

    #[test]
    fn uncertain_install_never_becomes_an_upgrade_on_timeout_or_retry() {
        let mut calls = 0;
        let out = before_changes(
            || {
                calls += 1;
                Err::<Option<()>, _>(io::ErrorKind::PermissionDenied.into())
            },
            |_| {},
        );
        assert!(out.is_err());
        assert_eq!(calls, 5);
        let mut seq = [Err(io::ErrorKind::Interrupted.into()), Ok(Some(7))].into_iter();
        assert_eq!(
            before_changes(|| seq.next().unwrap(), |_| {}).unwrap(),
            Some(7)
        );
        assert_eq!(
            before_changes(|| Ok::<_, io::Error>(None::<u8>), |_| panic!()).unwrap(),
            None
        );
    }
    #[test]
    fn publish_and_do_not_overwrite() {
        let d = TestDir::new();
        let p = d.policy();
        assert!(plain(&d.0).unwrap());
        assert!(publish(&p, OFF, temp, || Ok(true)).unwrap());
        assert_eq!(fs::read(&p).unwrap(), OFF);
        assert!(!publish(&p, b"replacement", temp, || Ok(true)).unwrap());
        assert_eq!(fs::read(&p).unwrap(), OFF);
        assert!(!p.with_extension("fresh.tmp").exists());
    }

    #[test]
    fn failed_or_declined_observation_does_not_publish() {
        let d = TestDir::new();
        let p = d.policy();
        assert!(!publish(&p, OFF, temp, || Ok(false)).unwrap());
        assert!(publish(&p, OFF, temp, || Err(io::Error::other("failed verify"))).is_err());
        assert!(absent(&p).unwrap());
        assert!(absent(&p.with_extension("fresh.tmp")).unwrap());
    }

    #[test]
    fn concurrent_publication_and_stale_temp_are_never_clobbered() {
        let d = TestDir::new();
        let p = d.policy();
        assert!(
            publish(&p, OFF, temp, || {
                fs::write(&p, b"other actor")?;
                Ok(true)
            })
            .is_err()
        );
        assert_eq!(fs::read(&p).unwrap(), b"other actor");
        fs::remove_file(&p).unwrap();
        let staging = p.with_extension("fresh.tmp");
        fs::write(&staging, b"other temp").unwrap();
        assert!(publish(&p, OFF, temp, || Ok(true)).is_err());
        assert!(absent(&p).unwrap());
        assert_eq!(fs::read(staging).unwrap(), b"other temp");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_and_dangling_leaf_are_not_absent() {
        use std::os::unix::fs::symlink;
        let d = TestDir::new();
        let outside = TestDir::new();
        symlink(&outside.0, d.0.join("parent")).unwrap();
        assert!(!absent(&d.0.join("parent").join("policy")).unwrap());
        let p = d.policy();
        symlink(outside.0.join("missing"), &p).unwrap();
        assert!(!absent(&p).unwrap());
    }
}
