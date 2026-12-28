//! Private service receipt. Only a missing file means "first check". The feed
//! floor cannot silently fall to zero after a sharing or parsing error.
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vpnte_base::types::{UnixMs, now_ms};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    max_seq: u64,
    checked_at: Option<UnixMs>,
}

impl Record {
    fn read(path: &Path) -> io::Result<Self> {
        match super::swap::read_record(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            result => result,
        }
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        crate::paths::write_synced(path, &serde_json::to_vec(self)?)
    }
}

/// The sequence of the newest accepted feed. An unknown floor disables the
/// staged service update, not the running service or installer.
pub fn accepted_seq(path: &Path) -> io::Result<u64> {
    Record::read(path).map(|r| r.max_seq)
}

/// One updater owns this file. Keep a verified higher sequence in memory on
/// write failure, but never use it to stage a release until the write succeeds.
#[derive(Default)]
pub(super) struct Sequence {
    newest: Record,
    stored: bool,
}

impl Sequence {
    pub(super) fn floor(&self) -> Option<u64> {
        self.stored.then_some(self.newest.max_seq)
    }

    pub(super) fn checked_at(&self) -> Option<UnixMs> {
        self.floor().and(self.newest.checked_at)
    }

    /// Only observe on automatic swap, including a release staged earlier.
    pub(super) fn for_install(&self, path: &Path) -> io::Result<u64> {
        let seq = self.floor().ok_or(io::ErrorKind::InvalidData)?;
        if accepted_seq(path)? != seq {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(seq)
    }

    /// At bootstrap and at the next explicit request, before using a cached
    /// result. A changed or previously unknown floor invalidates that cache.
    pub(super) fn refresh(&mut self, path: &Path) -> io::Result<bool> {
        let before = self.floor();
        self.stored = false;
        let disk = Record::read(path)?;
        if disk.max_seq < self.newest.max_seq {
            self.newest.save(path)?;
        } else {
            self.newest = disk;
        }
        self.stored = true;
        Ok(before != self.floor())
    }

    pub(super) fn accept(&mut self, path: &Path, seq: u64) -> io::Result<()> {
        if self.floor().is_none_or(|floor| seq < floor) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.stored = false;
        self.newest = Record {
            max_seq: seq,
            checked_at: Some(now_ms()),
        };
        // A read failure or a newer receipt while the mirror was answering
        // must not be overwritten by this response.
        let disk = Record::read(path)?;
        if disk.max_seq > seq {
            self.newest = disk;
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.newest.save(path)?;
        self.stored = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::testkit::TempDir;
    use std::fs;

    #[test]
    fn missing_is_distinct_from_incomplete_unreadable_and_oversize() {
        let dir = TempDir::new("sequence-limits");
        let file = dir.path().join("update.json");
        assert_eq!(accepted_seq(&file).unwrap(), 0);
        fs::create_dir(&file).unwrap();
        assert!(accepted_seq(&file).is_err());
        fs::remove_dir(&file).unwrap();
        for bad in ["", "{", "{}", r#"{"checkedAt":10}"#, r#"{"maxSeq":-1}"#] {
            fs::write(&file, bad).unwrap();
            assert!(accepted_seq(&file).is_err());
        }
        let mut data = br#"{"maxSeq":42}"#.to_vec();
        data.resize(64 * 1024, b' ');
        fs::write(&file, &data).unwrap();
        assert_eq!(accepted_seq(&file).unwrap(), 42);
        data.push(b' ');
        fs::write(&file, &data).unwrap();
        assert!(accepted_seq(&file).is_err());
        assert_eq!(fs::read(&file).unwrap(), data);
    }

    #[test]
    fn storage_recovery_never_lowers_an_observed_sequence() {
        let dir = TempDir::new("sequence-commit");
        let file = dir.path().join("update.json");
        let mut seq = Sequence::default();
        assert!(seq.refresh(&file).unwrap());
        seq.accept(&file, 9).unwrap();
        let blocker = file.with_extension("json.tmp");
        fs::create_dir(&blocker).unwrap();
        assert!(seq.accept(&file, 12).is_err());
        assert_eq!(accepted_seq(&file).unwrap(), 9);
        assert!(seq.for_install(&file).is_err());
        assert_eq!(seq.checked_at(), None);
        assert!(seq.refresh(&file).is_err());
        fs::remove_dir(&blocker).unwrap();
        assert!(seq.refresh(&file).unwrap());
        assert_eq!(seq.for_install(&file).unwrap(), 12);
        assert!(seq.checked_at().is_some());
        assert!(seq.accept(&file, 11).is_err());
        assert_eq!(accepted_seq(&file).unwrap(), 12);
        assert!(!seq.refresh(&file).unwrap());
    }

    #[test]
    fn a_late_mirror_cannot_replace_unreadable_or_newer_receipts() {
        let dir = TempDir::new("sequence-wait");
        let file = dir.path().join("update.json");
        let mut seq = Sequence::default();
        seq.refresh(&file).unwrap();
        for state in ["{", r#"{"maxSeq":25}"#] {
            fs::write(&file, state).unwrap();
            assert!(seq.for_install(&file).is_err());
            assert!(seq.accept(&file, 14).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), state);
            assert!(seq.for_install(&file).is_err());
            if state == "{" {
                assert!(seq.refresh(&file).is_err());
                fs::remove_file(&file).unwrap();
                seq.refresh(&file).unwrap();
            }
        }
        seq.refresh(&file).unwrap();
        assert_eq!(seq.for_install(&file).unwrap(), 25);
    }
}
