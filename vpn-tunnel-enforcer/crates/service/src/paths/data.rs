//! Existing machine data is never deleted or followed to "repair" unknown ownership.
//! Revalidating the known service paths is intentionally separate from any installer cleanup.
use std::{fs, io, path::Path};

fn link_or_reparse(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "service data path not confirmed",
    )
}
pub(super) fn plain_trusted(
    path: &Path,
    dir: bool,
    trust: impl FnOnce(&Path) -> bool,
) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if link_or_reparse(&m) || (dir && !m.is_dir()) || (!dir && !m.is_file()) || !trust(path) {
        return Err(refused());
    }
    Ok(())
}

pub(super) fn ensure_dir(
    path: &Path,
    trust: impl FnOnce(&Path) -> bool,
    create: impl FnOnce() -> io::Result<()>,
    check_privacy: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    match plain_trusted(path, true, trust) {
        Ok(()) => check_privacy(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create(), // must be a non-overwriting create.
        Err(e) => Err(e), // including a readable but unconfirmed folder; leave every prior byte.
    }
}

/// Bounded even if the file grows after its metadata was inspected. Oversize is unknown,
/// never a default. The ceiling is four times the largest service protocol frame to allow
/// pretty serialization of a valid request while rejecting accidental huge files.
pub(super) fn read_bounded(r: impl io::Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    io::Read::read_to_end(&mut r.take(limit as u64 + 1), &mut out)?;
    if out.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "service policy exceeds limit",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            static I: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "vpnte-data-guard-{}-{}",
                std::process::id(),
                I.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn bounded_read_preserves_exact_limit_but_not_a_prefix_of_larger_input() {
        assert_eq!(read_bounded(&b"abcd"[..], 4).unwrap(), b"abcd");
        assert!(read_bounded(&b"abcde"[..], 4).is_err());
    }
    #[test]
    fn inconclusive_or_untrusted_data_stays_intact_and_is_not_used() {
        let p = Scratch::new();
        let f = p.0.join("protection.json");
        fs::write(&f, b"old-choice").unwrap();
        assert!(
            ensure_dir(
                &p.0,
                |_| false,
                || panic!("must not replace"),
                || panic!("must not alter permissions")
            )
            .is_err()
        );
        assert_eq!(fs::read(f).unwrap(), b"old-choice");
    }
    #[test]
    fn only_confirmed_absence_creates_and_races_do_not_replace() {
        let p = Scratch::new();
        let sub = p.0.join("fresh");
        assert!(ensure_dir(&sub, |_| panic!(), || fs::create_dir(&sub), || panic!()).is_ok());
        let f = sub.join("protection.json");
        fs::write(&f, b"proof").unwrap();
        assert!(ensure_dir(&sub, |_| true, || panic!(), || Ok(())).is_ok());
        assert_eq!(fs::read(f).unwrap(), b"proof");
    }
    #[cfg(unix)]
    #[test]
    fn links_are_neither_evidence_nor_a_reason_to_touch_the_target() {
        let p = Scratch::new();
        let f = p.0.join("target");
        fs::write(&f, b"untouched").unwrap();
        let alias = p.0.join("alias");
        std::os::unix::fs::symlink(&f, &alias).unwrap();
        assert!(plain_trusted(&alias, false, |_| true).is_err());
        assert_eq!(fs::read(f).unwrap(), b"untouched");
    }
}
