use std::io::Write as _;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::*;

/// The bundled sing-box (from the compiled manifest: an engine bump keeps these tests valid).
fn bundled() -> Version {
    bundled_version("sing-box").unwrap()
}

/// A version newer than the bundled one, inside the compiled range.
fn next() -> Version {
    let b = bundled();
    Version(b.0, b.1, b.2 + 1)
}

/// Yet another one (a wrong version report).
fn after_next() -> Version {
    let n = next();
    Version(n.0, n.1, n.2 + 1)
}
use crate::download::open_held;
use crate::feed::{ArchiveEntry, EngineEntry, FEED_FILE, MemberEntry, SIG_FILE};
use crate::test_support::{TempDir, TestKey, sample_feed};

/// The checks the app runs, faked: the reported version and the config verdict.
struct Fake {
    version: Version,
    refuse: Option<&'static str>,
}

impl EngineCheck for Fake {
    async fn version(&self, _: &str, exe: &Path) -> std::io::Result<Version> {
        assert!(
            exe.is_file(),
            "checked in its version folder: {}",
            exe.display()
        );
        Ok(self.version)
    }
    async fn check_configs(&self, _: &str, _: &Path) -> Result<(), String> {
        self.refuse.map_or(Ok(()), |r| Err(r.to_owned()))
    }
}

struct Setup {
    _dir: TempDir,
    store: EngineStore,
    entry: EngineEntry,
    feed: Vec<u8>,
    sig: String,
    archive: PathBuf,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A sing-box `version` archive with two members, a feed listing it, signed by a test key.
fn setup(version: Version) -> Setup {
    let dir = TempDir::new("store");
    let resources = dir.path().join("resources");
    std::fs::create_dir_all(&resources).unwrap();
    std::fs::write(resources.join("wintun.dll"), b"wintun").unwrap();
    let archive = dir.path().join(format!("sing-box-{version}.zip"));
    let members = [
        ("sing-box.exe", b"exe bytes".as_slice()),
        ("libcronet.dll", b"dll bytes".as_slice()),
    ];
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
    for (name, body) in members {
        zip.start_file(
            format!("pkg/{name}"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap();
    let bytes = std::fs::read(&archive).unwrap();
    let mut feed = sample_feed(3);
    let entry = EngineEntry {
        version,
        archive: ArchiveEntry {
            url: "u".into(),
            size: bytes.len() as u64,
            sha256: sha(&bytes),
        },
        files: members
            .iter()
            .map(|(name, body)| MemberEntry {
                path: format!("pkg/{name}"),
                name: (*name).into(),
                sha256: sha(body),
            })
            .collect(),
        ..feed.engines[0].clone()
    };
    feed.engines[0] = entry.clone();
    let feed = serde_json::to_vec(&feed).unwrap();
    let key = TestKey::new();
    let sig = key.sign(&feed);
    let keys: &'static [_] = Box::leak(vec![key.public()].into_boxed_slice());
    let store = EngineStore::with_keys(dir.path().join("engines"), resources, keys);
    Setup {
        _dir: dir,
        store,
        entry,
        feed,
        sig,
        archive,
    }
}

impl Setup {
    async fn install(&self, check: &Fake) -> Result<Installed, InstallError> {
        let held = crate::download::Verified {
            path: self.archive.clone(),
            file: open_held(&self.archive).unwrap(),
        };
        self.store
            .install(&self.entry, &self.feed, &self.sig, held, check)
            .await
    }
}

/// Install: only the listed members, each checked, plus Wintun and the signed feed; the version
/// becomes active on trial with the bundled engine as previous, and resolves to its exe.
#[tokio::test]
async fn an_install_switches_the_engine_on_trial() {
    let s = setup(next());
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    let done = s
        .install(&Fake {
            version: next(),
            refuse: None,
        })
        .await
        .unwrap();
    assert_eq!((done.version, done.previous), (next(), Choice::Bundled));
    let dir = s.store.version_dir("sing-box", next());
    for file in [
        "sing-box.exe",
        "libcronet.dll",
        "wintun.dll",
        "update.json",
        "update.json.minisig",
    ] {
        assert!(dir.join(file).is_file(), "{file}");
    }
    assert!(
        !s.archive.exists(),
        "the archive is removed after the install"
    );
    let record = s.store.state().engine("sing-box").cloned().unwrap();
    assert_eq!(
        (record.active, record.trial),
        (Choice::Downloaded(next()), Some(0))
    );
    let resolved = s.store.resolve("sing-box");
    assert_eq!(resolved.exe, dir.join("sing-box.exe"));
    assert!(
        matches!(resolved.origin, Origin::Downloaded { version, on } if version == next() && on > 0)
    );
    assert_eq!(s.store.resolve("xray").origin, Origin::Bundled);
}

/// A refusal of our config, a wrong reported version or a changed member installs nothing:
/// no version folder left, the record still says bundled.
#[tokio::test]
async fn any_refusal_installs_nothing() {
    let nothing_left = |s: &Setup| {
        assert_eq!(s.store.state(), StoreState::default());
        let id_dir = s.store.version_dir("sing-box", next());
        let parent = id_dir.parent().unwrap().to_owned();
        let left: Vec<_> = std::fs::read_dir(&parent)
            .map(|d| d.flatten().count())
            .into_iter()
            .collect();
        assert!(left.iter().all(|n| *n == 0), "{left:?}");
    };
    let s = setup(next());
    let err = s
        .install(&Fake {
            version: next(),
            refuse: Some("dns_mode unknown"),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InstallError::ConfigRefused(r) if r == "dns_mode unknown"),
        "{err:?}"
    );
    nothing_left(&s);
    let s = setup(next());
    let err = s
        .install(&Fake {
            version: after_next(),
            refuse: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, InstallError::VersionMismatch { .. }),
        "{err:?}"
    );
    nothing_left(&s);
    let mut s = setup(next());
    s.entry.files[1].sha256 = "00".repeat(32);
    let err = s
        .install(&Fake {
            version: next(),
            refuse: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, InstallError::Feed),
        "the stored feed must list the entry: {err:?}"
    );
    nothing_left(&s);
}

/// A member whose bytes differ from the signed feed is refused while extracting.
#[test]
fn a_changed_member_is_refused() {
    let s = setup(next());
    let out = TempDir::new("extract");
    let mut members = s.entry.files.clone();
    members[0].sha256 = sha(b"other bytes");
    let mut file = open_held(&s.archive).unwrap();
    let err = install::extract(&mut file, &members, out.path()).unwrap_err();
    assert!(
        matches!(&err, InstallError::Member(name) if name == "sing-box.exe"),
        "{err:?}"
    );
    let out = TempDir::new("extract-ok");
    install::extract(&mut file, &s.entry.files, out.path()).unwrap();
    assert_eq!(
        std::fs::read(out.path().join("libcronet.dll")).unwrap(),
        b"dll bytes"
    );
}

/// Versions outside the compiled range, or not newer than the bundled one, are refused.
#[tokio::test]
async fn versions_outside_the_range_are_refused() {
    for version in [Version(1, 15, 0), bundled(), Version(1, 13, 9)] {
        let s = setup(version);
        let err = s
            .install(&Fake {
                version,
                refuse: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, InstallError::NotAllowed(v) if v == version),
            "{version}"
        );
    }
}

/// The trial: a successful start ends it; three failed starts in a row go back by themselves.
#[tokio::test]
async fn a_failed_trial_goes_back() {
    let s = setup(next());
    s.install(&Fake {
        version: next(),
        refuse: None,
    })
    .await
    .unwrap();
    assert_eq!(s.store.record_start("sing-box", false).unwrap(), None);
    assert_eq!(s.store.record_start("sing-box", false).unwrap(), None);
    assert_eq!(s.store.fallback("sing-box").origin, Origin::Bundled);
    let rolled = s.store.record_start("sing-box", false).unwrap().unwrap();
    assert_eq!((rolled.from, rolled.to), (next(), Choice::Bundled));
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    // svcupd-a4: the version that failed is remembered; the switch back runs what it said.
    let record = s.store.state().engine("sing-box").cloned().unwrap();
    assert_eq!(record.failed, vec![next()]);
    assert!(matches!(
        s.store.fallback("sing-box").origin,
        Origin::Downloaded { version, .. } if version == next()
    ));
    // Proven: no more automatic switching.
    assert!(s.store.revert_previous("sing-box").unwrap());
    assert_eq!(s.store.record_start("sing-box", false).unwrap(), None);
    let s = setup(next());
    s.install(&Fake {
        version: next(),
        refuse: None,
    })
    .await
    .unwrap();
    assert_eq!(s.store.record_start("sing-box", true).unwrap(), None);
    for _ in 0..3 {
        assert_eq!(s.store.record_start("sing-box", false).unwrap(), None);
    }
}

/// «Вернуть встроенную» / «Вернуть предыдущую», and a feed that no longer verifies is ignored.
#[tokio::test]
async fn reverting_by_hand() {
    let s = setup(next());
    s.install(&Fake {
        version: next(),
        refuse: None,
    })
    .await
    .unwrap();
    s.store.revert_bundled("sing-box").unwrap();
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    assert!(s.store.revert_previous("sing-box").unwrap());
    assert!(matches!(
        s.store.resolve("sing-box").origin,
        Origin::Downloaded { .. }
    ));
    let dir = s.store.version_dir("sing-box", next());
    std::fs::write(dir.join("update.json"), b"{}").unwrap();
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    s.store.tidy("sing-box");
    assert_eq!(
        s.store.state().engine("sing-box").map(|r| r.active),
        Some(Choice::Bundled)
    );
    assert!(!dir.exists(), "an unusable version is removed");
}

/// D-S7 (p-svc-update): the app's store installs only versions past the bundled one; the helper
/// service's store (`not_below_bundled`) also takes the bundled version from the signed feed,
/// keeps it through `tidy` and runs it, so a swapped service exe finds engines its pins accept.
#[tokio::test]
async fn the_service_store_takes_the_bundled_version_from_the_feed() {
    let check = Fake {
        version: bundled(),
        refuse: None,
    };
    let s = setup(bundled());
    let err = s.install(&check).await.unwrap_err();
    assert!(
        matches!(err, InstallError::NotAllowed(v) if v == bundled()),
        "{err:?}"
    );
    let mut s = setup(bundled());
    s.store = s.store.clone().not_below_bundled();
    let done = s.install(&check).await.unwrap();
    assert_eq!(done.version, bundled());
    s.store.tidy("sing-box");
    let resolved = s.store.resolve("sing-box");
    assert_eq!(
        resolved.exe,
        s.store
            .version_dir("sing-box", bundled())
            .join("sing-box.exe")
    );
    assert!(matches!(resolved.origin, Origin::Downloaded { version, .. } if version == bundled()));
}

/// A missing or temporarily corrupt index is not proof that every version folder is unused.
#[test]
fn cleanup_does_not_erase_versions_when_the_store_index_cannot_be_read() {
    let dir = TempDir::new("unreadable-index");
    let root = dir.path().join("engines");
    let store = EngineStore::new(root.clone(), dir.path().join("bundled"));
    let folder = store.version_dir("sing-box", next());
    std::fs::create_dir_all(&folder).unwrap();
    let marker = folder.join("fixture.txt");
    std::fs::write(&marker, b"fixture").unwrap();
    store.tidy("sing-box");
    assert!(marker.is_file(), "initially missing index");
    std::fs::write(root.join(state::STATE_FILE), b"{").unwrap();
    store.tidy("sing-box");
    assert!(marker.is_file(), "corrupt index");
    // A successfully decoded, explicitly empty index can still reclaim an orphan.
    state::write(&root, &StoreState::default()).unwrap();
    store.tidy("sing-box");
    assert!(!folder.exists());
}

/// AT-11-010: read-only resolution may fall back but a failed read is not permission
/// to replace the index or erase another engine's rollback state.
#[tokio::test]
async fn a_corrupt_index_blocks_writes_but_not_the_bundled_fallback() {
    let s = setup(next());
    let index = s.store.root.join(state::STATE_FILE);
    let dir = s.store.version_dir("sing-box", next());
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("fixture.txt");
    std::fs::write(&marker, b"saved").unwrap();
    std::fs::write(&index, b"{").unwrap();
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    assert!(s.store.record_start("sing-box", false).is_err());
    assert!(s.store.revert_previous("sing-box").is_err());
    assert!(s.store.revert_bundled("xray").is_err());
    assert!(matches!(
        s.install(&Fake {
            version: next(),
            refuse: None
        })
        .await,
        Err(InstallError::Io(_))
    ));
    assert_eq!(std::fs::read(index).unwrap(), b"{");
    assert_eq!(std::fs::read(marker).unwrap(), b"saved");
}

/// A sharing violation during early startup is not a missing or invalid signed feed.
#[tokio::test]
async fn a_held_feed_or_index_is_retried_without_destroying_the_installation() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let s = setup(next());
    s.install(&Fake {
        version: next(),
        refuse: None,
    })
    .await
    .unwrap();
    let before = s.store.state();
    let dir = s.store.version_dir("sing-box", next());
    for path in [
        s.store.root.join(state::STATE_FILE),
        dir.join(FEED_FILE),
        dir.join(SIG_FILE),
    ] {
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
        s.store.tidy("sing-box");
        drop(held);
        assert_eq!(s.store.state(), before);
        assert!(matches!(
            s.store.resolve("sing-box").origin,
            Origin::Downloaded { .. }
        ));
    }
}

#[tokio::test]
async fn a_refused_retry_keeps_the_active_and_previous_copies() {
    let s = setup(next());
    let archive = std::fs::read(&s.archive).unwrap();
    let accept = Fake {
        version: next(),
        refuse: None,
    };
    let refuse = Fake {
        version: next(),
        refuse: Some("config not accepted"),
    };
    s.install(&accept).await.unwrap();
    let dir = s.store.version_dir("sing-box", next());
    let files = [
        "sing-box.exe",
        "libcronet.dll",
        "wintun.dll",
        FEED_FILE,
        SIG_FILE,
    ];
    let snapshot = || files.map(|name| std::fs::read(dir.join(name)).unwrap());
    let stored = snapshot();
    for previous in [false, true] {
        if previous {
            s.store.revert_bundled("sing-box").unwrap();
        }
        let before = s.store.state();
        std::fs::write(&s.archive, &archive).unwrap();
        assert!(matches!(
            s.install(&refuse).await,
            Err(InstallError::ConfigRefused(_))
        ));
        assert_eq!(s.store.state(), before);
        assert_eq!(snapshot(), stored);
    }
    std::fs::write(&s.archive, &archive).unwrap();
    s.install(&accept).await.unwrap();
    assert!(matches!(
        s.store.resolve("sing-box").origin,
        Origin::Downloaded { .. }
    ));
    assert_eq!(snapshot(), stored);
}

#[test]
fn the_trial_counter_never_wraps_around() {
    let s = setup(next());
    let mut state = StoreState::default();
    let record = state.engine_mut("sing-box");
    record.active = Choice::Downloaded(next());
    record.trial = Some(u8::MAX);
    state::write(&s.store.root, &state).unwrap();
    assert_eq!(
        s.store.record_start("sing-box", false).unwrap().unwrap().to,
        Choice::Bundled
    );
}

#[test]
fn pruning_only_reclaims_version_directories_of_known_engines() {
    let s = setup(next());
    state::write(&s.store.root, &StoreState::default()).unwrap();
    for (id, name) in [
        ("sing-box", "notes"),
        ("sing-box", "+1.2.3"),
        ("other", "1.2.3"),
    ] {
        let dir = s.store.root.join(id).join(name);
        std::fs::create_dir_all(&dir).unwrap();
        s.store.prune(id);
        assert!(dir.is_dir());
    }
}

/// A user switch can happen while the in-flight install is checking a config. It
/// wins over completion. Startup maintenance must not remove the checked folder.
#[tokio::test]
async fn a_late_check_does_not_override_a_manual_revert() {
    struct Switch<'a>(&'a EngineStore);
    impl EngineCheck for Switch<'_> {
        async fn version(&self, id: &str, exe: &Path) -> std::io::Result<Version> {
            self.0.prune(id);
            self.0.tidy(id);
            assert!(exe.is_file());
            Ok(next())
        }
        async fn check_configs(&self, id: &str, _: &Path) -> Result<(), String> {
            self.0.revert_bundled(id).unwrap();
            Ok(())
        }
    }
    let s = setup(next());
    let archive = std::fs::read(&s.archive).unwrap();
    s.install(&Fake {
        version: next(),
        refuse: None,
    })
    .await
    .unwrap();
    std::fs::write(&s.archive, archive).unwrap();
    let held = crate::download::Verified {
        path: s.archive.clone(),
        file: open_held(&s.archive).unwrap(),
    };
    let result = s
        .store
        .install(&s.entry, &s.feed, &s.sig, held, &Switch(&s.store.clone()))
        .await;
    assert!(matches!(result, Err(InstallError::Io(_))));
    assert_eq!(s.store.resolve("sing-box").origin, Origin::Bundled);
    assert!(s.store.revert_previous("sing-box").unwrap());
    assert!(matches!(
        s.store.resolve("sing-box").origin,
        Origin::Downloaded { .. }
    ));
}
