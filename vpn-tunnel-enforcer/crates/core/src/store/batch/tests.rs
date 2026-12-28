use std::cell::Cell;

use super::*;
use crate::test_support::TempDir;

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
struct One {
    number: u32,
}
impl Document for One {
    const FILE: &'static str = "settings.json";
    const VERSION: u32 = 1;
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
struct Two {
    marker: String,
}
impl Document for Two {
    const FILE: &'static str = "themes.json";
    const VERSION: u32 = 1;
}

struct Fixture {
    temp: TempDir,
    a: Store<One>,
    b: Store<Two>,
}
const ORIGINAL: &str = "{ \"marker\" : \"synthetic private marker\" }";
impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new("settings-batch");
        temp.write(Two::FILE, ORIGINAL);
        let a = Store::<One>::open_with_initial(temp.path(), || One { number: 11 });
        let b = Store::<Two>::open(temp.path());
        Self { temp, a, b }
    }
    fn batch(&self) -> Batch<'_> {
        let mut batch = Batch::new(self.temp.path());
        batch
            .stage(&self.a, &self.a.snapshot(), &One { number: 23 })
            .unwrap();
        batch
            .stage(
                &self.b,
                &self.b.snapshot(),
                &Two {
                    marker: "new theme".into(),
                },
            )
            .unwrap();
        batch
    }
    /// Stop after the first k renames, before retiring the undo record.
    fn interrupted(&self, k: usize) -> PathBuf {
        let batch = self.batch();
        let root = self.temp.path();
        let sealed = batch.journal.sealed(root).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("synthetic private marker"));
        let receipt = self.temp.write(RECORD, &sealed);
        for edit in batch.edits.iter().take(k) {
            self.temp.write(edit.name, &edit.next);
        }
        receipt
    }
}

#[test]
fn notifications_and_hooks_are_after_the_last_save_and_before_writer_release() {
    let f = Fixture::new();
    let r1 = f.a.subscribe();
    let r2 = f.b.subscribe();
    let called = Cell::new(false);
    let mut batch = f.batch();
    batch.on_commit(|| {
        assert_eq!(f.a.snapshot().number, 23);
        assert_eq!(f.b.snapshot().marker, "new theme");
        assert!(f.a.writer.try_lock().is_none());
        assert!(f.b.writer.try_lock().is_none());
        assert!(!r1.has_changed().unwrap());
        assert!(!r2.has_changed().unwrap());
        called.set(true);
    });
    batch.commit().unwrap();
    assert!(called.get());
    assert_eq!(*r1.borrow(), 1);
    assert_eq!(*r2.borrow(), 1);
    assert!(f.a.writer.try_lock().is_some());
    assert_eq!(Store::<One>::open(f.temp.path()).snapshot(), f.a.snapshot());
    assert_eq!(Store::<Two>::open(f.temp.path()).snapshot(), f.b.snapshot());
    assert!(!recover_batch(f.temp.path()).unwrap());
}

#[test]
fn second_write_failure_restores_absence_and_exact_original_without_publication() {
    for reverse in [false, true] {
        let f = Fixture::new();
        let r1 = f.a.subscribe();
        let r2 = f.b.subscribe();
        let mut batch = f.batch();
        if reverse {
            batch.edits.reverse();
            batch.journal.items.reverse();
        }
        batch.on_commit(|| panic!("failed writes must not run hooks"));
        let error = batch
            .commit_with(|i, p, bytes, replace| {
                if i == 1 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                publish_atomic(p, bytes, replace)
            })
            .unwrap_err();
        assert_eq!(error.user_msg().key, "core.transfer.write");
        assert_eq!(f.a.snapshot().number, 11);
        assert!(!f.a.path().exists());
        assert_eq!(f.temp.read(Two::FILE), ORIGINAL);
        assert!(!r1.has_changed().unwrap());
        assert!(!r2.has_changed().unwrap());
        assert!(!recover_batch(f.temp.path()).unwrap());
    }
}

#[test]
fn interrupted_renames_recover_before_reopening_even_after_full_publication() {
    for count in 0..=2 {
        let f = Fixture::new();
        f.interrupted(count);
        assert!(recover_batch(f.temp.path()).unwrap());
        assert!(!f.a.path().exists());
        assert_eq!(f.temp.read(Two::FILE), ORIGINAL);
        assert!(!recover_batch(f.temp.path()).unwrap());
    }
}

#[test]
fn changed_file_is_not_undone_or_treated_as_missing_and_the_record_is_retained() {
    let f = Fixture::new();
    let receipt = f.interrupted(2);
    let changed = r#"{"number":94}"#;
    f.temp.write(One::FILE, changed);
    assert_eq!(
        recover_batch(f.temp.path()).unwrap_err().user_msg().key,
        "core.transfer.recovery"
    );
    assert_eq!(f.temp.read(One::FILE), changed);
    assert_eq!(f.temp.read(Two::FILE), ORIGINAL);
    assert!(receipt.exists());
    let mut batch = Batch::new(f.temp.path());
    assert!(
        batch
            .stage(&f.a, &f.a.snapshot(), &One { number: 54 })
            .is_err()
    );
    assert_eq!(f.temp.read(One::FILE), changed);
}

#[test]
fn wrong_directory_bad_seal_and_unknown_targets_cannot_authorize_writes() {
    let f = Fixture::new();
    let original = f.interrupted(2);
    let other = Fixture::new();
    other.temp.write(RECORD, std::fs::read(&original).unwrap());
    assert!(recover_batch(other.temp.path()).is_err());
    assert_eq!(other.temp.read(Two::FILE), ORIGINAL);
    for bad in [
        b"not a receipt".to_vec(),
        Journal {
            version: 1,
            items: vec![Saved {
                name: "unrelated.txt".into(),
                previous: None,
                replacement: digest(b"must survive"),
            }],
        }
        .sealed(f.temp.path())
        .unwrap(),
    ] {
        f.temp.write(RECORD, bad);
        f.temp.write("unrelated.txt", "must survive");
        assert!(recover_batch(f.temp.path()).is_err());
        assert_eq!(f.temp.read("unrelated.txt"), "must survive");
    }
}

#[test]
fn stale_or_busy_stage_poisons_the_entire_batch_without_writing() {
    let f = Fixture::new();
    let occupied = f.b.writer.lock();
    let mut batch = Batch::new(f.temp.path());
    batch
        .stage(&f.a, &f.a.snapshot(), &One { number: 4 })
        .unwrap();
    assert!(batch.stage(&f.b, &f.b.snapshot(), &Two::default()).is_err());
    drop(occupied);
    assert!(batch.commit().is_err());
    assert!(!f.a.path().exists());
    let mut batch = Batch::new(f.temp.path());
    assert!(
        batch
            .stage(&f.a, &One::default(), &One { number: 5 })
            .is_err()
    );
    assert!(!f.a.path().exists());
}

#[test]
fn external_edit_before_a_rename_is_preserved_and_other_files_reverted() {
    let f = Fixture::new();
    let batch = f.batch();
    let changed = r#"{"marker":"later write"}"#;
    f.temp.write(Two::FILE, changed);
    assert_eq!(
        batch.commit().unwrap_err().user_msg().key,
        "core.transfer.stale"
    );
    assert!(!f.a.path().exists());
    assert_eq!(f.temp.read(Two::FILE), changed);
    assert!(!recover_batch(f.temp.path()).unwrap());
}

#[test]
fn pending_receipt_is_never_overwritten_by_another_import() {
    let f = Fixture::new();
    let receipt = f.interrupted(0);
    let old = std::fs::read(&receipt).unwrap();
    assert!(f.batch().commit().is_err());
    assert_eq!(std::fs::read(receipt).unwrap(), old);
    assert!(!f.a.path().exists());
    assert!(recover_batch(f.temp.path()).unwrap());
}

#[test]
fn disappearance_of_a_loaded_store_is_not_a_new_seed() {
    let f = Fixture::new();
    std::fs::remove_file(f.b.path()).unwrap();
    let mut batch = Batch::new(f.temp.path());
    assert_eq!(
        batch
            .stage(&f.b, &f.b.snapshot(), &Two::default())
            .unwrap_err()
            .user_msg()
            .key,
        "core.transfer.stale"
    );
    drop(batch);
    assert!(!f.b.path().exists());
    let mut batch = Batch::new(f.temp.path());
    f.temp.write(One::FILE, r#"{"number":11}"#);
    assert!(
        batch
            .stage(&f.a, &f.a.snapshot(), &One { number: 5 })
            .is_err()
    );
}

#[test]
fn unresolved_rollback_gets_a_notice_and_never_discards_a_later_document() {
    let f = Fixture::new();
    assert!(!batch_pending(f.temp.path()));
    let error = f
        .batch()
        .commit_with(|i, p, bytes, replace| {
            if i == 1 {
                f.temp.write(One::FILE, r#"{"number":45}"#);
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            publish_atomic(p, bytes, replace)
        })
        .unwrap_err();
    assert_eq!(error.user_msg().key, "core.transfer.recovery");
    assert!(batch_pending(f.temp.path()));
    assert_eq!(f.temp.read(One::FILE), r#"{"number":45}"#);
    assert!(matches!(f.a.mode(), Mode::ReadOnly(_)));
    assert!(f.b.update(|doc| doc.marker = "other".into()).is_err());
    assert_eq!(f.temp.read(Two::FILE), ORIGINAL);
}
