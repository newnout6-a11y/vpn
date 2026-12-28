//! Maintenance reads must distinguish an empty journal from an unreadable or
//! partially decoded one. Runtime startup can continue with defaults; uninstall
//! and logon recovery cannot use those defaults as proof of a completed rollback.
use std::collections::HashSet;
use std::io;
use std::path::Path;

use serde::Deserialize;

use super::{
    Backend, Document, Feature, Journal, Mutex, Record, RegAdmit, RollbackReport, RwLock, Store,
    TweakDoc, Writer, admitted, lock,
};

/// A checked snapshot and the exclusive cross-process lock covering it. This
/// type intentionally doesn't expose Journal's methods which would lock again.
pub struct CheckedJournal {
    journal: Journal,
    _held: lock::Held,
}

impl CheckedJournal {
    /// Open an existing journal only. No fallback to a default document, no list
    /// repair and no quarantine. An absent path creates no folder or lock file.
    pub fn open(root: &Path, admit_reg: RegAdmit) -> io::Result<Option<Self>> {
        if !regular(&root.join(TweakDoc::FILE))? {
            return Ok(None);
        }
        regular(&root.join(lock::LOCK_FILE))?;
        let held = lock::try_now(root)?;
        let store =
            Store::<TweakDoc>::open_checked(root, |bytes, doc| valid(bytes, doc, admit_reg))?
                .ok_or(io::ErrorKind::InvalidData)?;
        Ok(Some(Self {
            _held: held,
            journal: Journal {
                root: root.to_path_buf(),
                store: RwLock::new(store),
                notice: Mutex::new(None),
                admit_reg,
                lock: Mutex::new(()),
                me: Writer::current(),
            },
        }))
    }

    /// The writer under this lock, not a separately opened stale snapshot.
    pub fn writer(&self) -> Option<Writer> {
        self.journal.doc(|d| d.writer)
    }

    /// Names only. Old receipts can never become new rollback obligations.
    pub fn legacy_pending(&self) -> Vec<super::LegacyKey> {
        self.journal.legacy_pending()
    }

    pub fn holds(&self, features: &[Feature]) -> bool {
        self.journal
            .doc(|d| d.records.iter().any(|r| features.contains(&r.feature)))
    }

    /// Restore the admitted, still-owned values. The ordinary rollback logs a
    /// failed retirement commit and leaves it for next start. This may be the last
    /// start, so propagate any such failure instead of claiming the file is clean.
    pub fn rollback(
        &self,
        backend: &dyn Backend,
        features: &[Feature],
    ) -> io::Result<RollbackReport> {
        let report = self.journal.rollback_held(backend, features);
        let unretired = self.journal.doc(|d| {
            d.records
                .iter()
                .any(|r| features.contains(&r.feature) && !report.failed.contains(&r.target))
        });
        if unretired {
            return Err(io::Error::other("rollback journal could not be committed"));
        }
        Ok(report)
    }
}

/// A path classification, not a guarantee against concurrent renames. Only an
/// actual missing path is absence. Never follow a redirected journal or lock.
fn regular(path: &Path) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if !meta.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(true)
}

fn valid(bytes: &[u8], doc: &TweakDoc, admit_reg: RegAdmit) -> bool {
    // TweakDoc's normal decoder intentionally skips isolated malformed rows.
    // Read the same bytes strictly before authorizing a maintenance operation.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Strict {
        #[serde(default = "current")]
        schema_version: u32,
        records: Vec<Record>,
        #[serde(default)]
        legacy_pending: Vec<super::LegacyKey>,
    }
    fn current() -> u32 {
        TweakDoc::VERSION
    }
    let Ok(strict) = serde_json::from_slice::<Strict>(bytes) else {
        return false;
    };
    let mut seen = HashSet::new();
    strict.schema_version == TweakDoc::VERSION
        && strict.records == doc.records
        && strict.legacy_pending == doc.legacy_pending
        && doc
            .records
            .iter()
            .all(|r| seen.insert(&r.target) && admitted(r, admit_reg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use crate::tweaks::journal::{EnvVar, Target, Val, no_registry};
    use crate::tweaks::test_support::Fake;

    #[test]
    fn maintenance_rejects_unproven_data_without_quarantining_it() {
        let dir = TempDir::new("checked-journal");
        let file = dir.path().join(TweakDoc::FILE);
        let open = || CheckedJournal::open(dir.path(), no_registry);
        assert!(open().unwrap().is_none());
        for body in [
            "{",
            "{}",
            r#"{"records":[null]}"#,
            r#"{"records":[],"legacyPending":[null]}"#,
            r#"{"records":[],"legacyPending":[{"env":"unknown"}]}"#,
            r#"{"records":[{"feature":"unexpected"}]}"#,
            r#"{"records":[],"schemaVersion":2}"#,
            r#"{"records":[],"schemaVersion":"1"}"#,
            r#"{"records":[],"schemaVersion":null}"#,
            r#"{"records":[],"records":[]}"#,
        ] {
            std::fs::write(&file, body).unwrap();
            assert!(open().is_err(), "{body}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body);
            assert!(!dir.path().join("tweaks.json.notice").exists());
        }
        let max = TweakDoc::MAX_BYTES.unwrap();
        std::fs::File::create(&file)
            .unwrap()
            .set_len(max + 1)
            .unwrap();
        assert!(open().is_err());
        assert_eq!(std::fs::metadata(&file).unwrap().len(), max + 1);
    }

    #[test]
    fn maintenance_does_not_confuse_a_directory_with_an_absent_journal() {
        let dir = TempDir::new("checked-directory");
        std::fs::create_dir(dir.path().join(TweakDoc::FILE)).unwrap();
        assert!(CheckedJournal::open(dir.path(), no_registry).is_err());
    }

    #[test]
    fn maintenance_retains_the_lock_and_retryable_record() {
        let dir = TempDir::new("checked-rollback");
        let addr = Target::Env {
            var: EnvVar::HttpProxy,
        };
        let fake = Fake::with(&[(addr.clone(), Val::Sz("original".into()))]);
        Journal::open(dir.path(), no_registry)
            .apply(
                &fake,
                &[(Feature::SoftEnv, addr.clone(), Val::Sz("fixture".into()))],
            )
            .unwrap();
        let open = || CheckedJournal::open(dir.path(), no_registry);
        let journal = open().unwrap().unwrap();
        assert!(open().is_err(), "lock spans validation and rollback");
        assert_eq!(journal.writer(), Some(Writer::current()));
        let env = [Feature::SoftEnv];
        fake.fail_write.lock().insert(addr.clone());
        assert!(!journal.rollback(&fake, &env).unwrap().is_complete());
        assert!(journal.holds(&env));
        drop(journal);
        fake.fail_write.lock().clear();
        let retry = open().unwrap().unwrap();
        assert!(retry.rollback(&fake, &env).unwrap().is_complete());
        assert!(!retry.holds(&env));
        assert!(open().is_err(), "the logon retry is updated before unlock");
        drop(retry);
        assert_eq!(fake.get(&addr), Val::Sz("original".into()));
        assert!(!open().unwrap().unwrap().holds(&env));
    }
}
