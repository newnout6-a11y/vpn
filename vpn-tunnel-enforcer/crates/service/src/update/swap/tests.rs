use std::process::{Command, Stdio};

use super::*;
use crate::update::testkit::{TempDir, TestKey, feed, service_entry};

const OLD: Version = Version(2, 0, 0);
const NEW: Version = Version(2, 0, 1);

/// An install folder with an "exe" (plain bytes) and its staging folder.
fn install(tag: &str) -> (TempDir, SwapFiles) {
    let dir = TempDir::new(tag);
    let files = SwapFiles::unvetted(&dir.path().join("vpnte-service.exe"));
    std::fs::create_dir_all(&files.staging).expect("staging");
    std::fs::write(&files.exe, b"old exe").expect("old exe");
    std::fs::write(files.staged(NEW), b"new exe").expect("staged exe");
    (dir, files)
}

/// [`ready`] as `(exe, version)`.
fn staged_at(
    files: &SwapFiles,
    keys: &[vpnte_update::feed::PublicKey],
    own: Version,
    max_seq: u64,
) -> Option<(PathBuf, Version)> {
    ready(files, keys, own, max_seq).map(|s| (s.exe, s.version))
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}

/// D-S3, checked on this machine: the entry of a running exe cannot be replaced while the image
/// has one name (error 5), and can once it has a second one; the process runs on, the old bytes
/// stay reachable under that second name.
#[test]
fn a_running_exe_is_replaced_through_its_second_name() {
    let (_dir, files) = install("running");
    let system = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    let ping = std::fs::read(system.join("System32").join("PING.EXE")).expect("ping.exe");
    std::fs::write(&files.exe, &ping).expect("exe copy");
    // Loopback only, a few seconds: nothing listens, nothing leaves the machine.
    let mut child = Command::new(&files.exe)
        .args(["-n", "20", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .expect("started");
    let plain = replace(&files.staged(NEW), &files.exe).expect_err("one name: refused");
    assert_eq!(plain.raw_os_error(), Some(5), "{plain:?}");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    assert_eq!(read(&files.exe), b"new exe");
    assert_eq!(
        read(&files.prev()),
        ping,
        "the running image keeps its second name"
    );
    assert!(child.try_wait().expect("state").is_none(), "still running");
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        marker(&files),
        Some(Marker {
            from: OLD,
            to: NEW,
            starts: 0
        })
    );
}

/// Three starts of the new exe that never ran [`TRIAL_RUN`]: the fourth puts the previous exe
/// back and asks for a restart; the old exe's start then keeps the spent marker as the record
/// that the version failed, and removes the failed exe's second name.
#[test]
fn three_failed_starts_bring_the_previous_exe_back() {
    let (_dir, files) = install("trial");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    for n in 1..=TRIAL_STARTS {
        assert_eq!(at_start(&files, NEW).expect("start"), AtStart::Trial(n));
    }
    assert_eq!(
        at_start(&files, NEW).expect("start"),
        AtStart::RolledBack(OLD)
    );
    assert_eq!(read(&files.exe), b"old exe");
    assert_eq!(read(&files.failed()), b"new exe");
    // svcfix-b4: the rollback is reported once, by the first start after it.
    assert_eq!(
        at_start(&files, OLD).expect("old start"),
        AtStart::After(NEW)
    );
    assert!(failed_before(&files, NEW));
    assert!(!files.failed().exists() && !files.prev().exists());
    assert_eq!(at_start(&files, OLD).expect("again"), AtStart::Normal);
    assert!(failed_before(&files, NEW), "the record stays");
}

/// A start that ran long enough ends the trial: no marker, no previous exe, nothing skipped.
#[test]
fn a_settled_trial_leaves_nothing_behind() {
    let (_dir, files) = install("settled");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    assert_eq!(at_start(&files, NEW).expect("start"), AtStart::Trial(1));
    assert!(settled(&files, NEW, 1).unwrap());
    assert_eq!(marker(&files), None);
    assert!(!files.prev().exists());
    assert_eq!(at_start(&files, NEW).expect("next start"), AtStart::Normal);
    assert!(!failed_before(&files, NEW));
}

/// Power lost between the steps: the next start always finds an exe and goes on from there.
#[test]
fn every_power_loss_state_leaves_an_exe_that_goes_on() {
    let pending = Marker {
        from: OLD,
        to: NEW,
        starts: 0,
    };
    // Marker written, nothing else: the old exe drops it (the staged file stays for a retry).
    let (_dir, files) = install("loss-marker");
    write_marker(&files, &pending).expect("marker");
    assert_eq!(at_start(&files, OLD).expect("start"), AtStart::Normal);
    assert_eq!(
        (marker(&files), read(&files.exe)),
        (None, b"old exe".to_vec())
    );
    assert!(files.staged(NEW).exists());
    // Marker and second name, entry not replaced: the same, and the link goes.
    let (_dir, files) = install("loss-link");
    write_marker(&files, &pending).expect("marker");
    std::fs::hard_link(&files.exe, files.prev()).expect("link");
    assert_eq!(at_start(&files, OLD).expect("start"), AtStart::Normal);
    assert!(marker(&files).is_none() && !files.prev().exists());
    // Entry replaced: the new exe counts its trial.
    let (_dir, files) = install("loss-replaced");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    assert_eq!(at_start(&files, NEW).expect("start"), AtStart::Trial(1));
    // A rollback cut after the failing exe got its second name: the repeat skips the link.
    let (_dir, files) = install("loss-rollback");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    let spent = Marker {
        starts: TRIAL_STARTS,
        ..pending
    };
    write_marker(&files, &spent).expect("spent");
    std::fs::hard_link(&files.exe, files.failed()).expect("second name");
    assert_eq!(
        at_start(&files, NEW).expect("start"),
        AtStart::RolledBack(OLD)
    );
    assert_eq!(read(&files.exe), b"old exe");
    // An installer put a third version in place: every leftover goes, nothing is skipped.
    let (_dir, files) = install("loss-installer");
    swap_in(&files, &files.staged(NEW), OLD, NEW).expect("swapped");
    assert_eq!(
        at_start(&files, Version(2, 0, 2)).expect("start"),
        AtStart::Normal
    );
    assert!(marker(&files).is_none() && !files.prev().exists());
}

/// Only a staged exe that the signed feed next to it lists, above the running version, with the
/// listed size and hash, not failed here before (and recorded as probed), may go in.
#[test]
fn only_a_verified_newer_exe_is_ready() {
    let (_dir, files) = install("ready");
    let key = TestKey::new();
    let put_feed = |entry_bytes: &[u8], version: Version, key: &TestKey| {
        let entry = service_entry(version, entry_bytes);
        let bytes = serde_json::to_vec(&feed(5, Some(entry.clone()))).expect("json");
        std::fs::write(files.staging.join(FEED_FILE), &bytes).expect("feed");
        std::fs::write(files.staging.join(SIG_FILE), key.sign(&bytes)).expect("sig");
        passed(&files, &entry, staged_with()).expect("probe record");
    };
    put_feed(b"new exe", NEW, &key);
    assert_eq!(
        staged_at(&files, key.keys(), OLD, 0),
        Some((files.staged(NEW), NEW))
    );
    assert_eq!(
        staged_at(&files, key.keys(), NEW, 0),
        None,
        "not above the running one"
    );
    assert_eq!(
        staged_at(&files, TestKey::new().keys(), OLD, 0),
        None,
        "another key"
    );
    put_feed(b"other bytes", NEW, &key);
    assert_eq!(
        staged_at(&files, key.keys(), OLD, 0),
        None,
        "the file is not the listed one"
    );
    put_feed(b"new exe", NEW, &key);
    let spent = Marker {
        from: OLD,
        to: NEW,
        starts: TRIAL_STARTS,
    };
    write_marker(&files, &spent).expect("record");
    assert_eq!(
        staged_at(&files, key.keys(), OLD, 0),
        None,
        "failed here before"
    );
}

/// svcupd-a3: a staged release from a feed older than the newest one accepted stays out (the
/// owner may have withdrawn it since).
#[test]
fn a_staged_release_from_an_older_feed_is_not_ready() {
    let (_dir, files) = install("seq");
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    assert!(
        staged_at(&files, key.keys(), OLD, 5).is_some(),
        "seq 5 itself"
    );
    assert_eq!(staged_at(&files, key.keys(), OLD, 6), None);
    drop_staged(&files);
    assert!(!files.staged(NEW).exists() && !files.staging.join(FEED_FILE).exists());
}

#[test]
fn a_staged_release_obeys_the_mirror_expiry_boundary() {
    let (_dir, files) = install("expiry");
    let key = TestKey::new();
    let keys = key.keys();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let (bytes, sig) = read_local(&files.staging).unwrap();
    let listing = verify(&bytes, std::str::from_utf8(&sig).unwrap(), keys).unwrap();
    let issued = listing.issued.parse::<jiff::Timestamp>().unwrap();
    let deadline = issued
        .checked_add(vpnte_update::policy::MAX_FEED_AGE)
        .unwrap();
    let tick = Duration::from_nanos(1);
    let ready = |at| ready_at(&files, keys, OLD, listing.seq, at).is_some();
    assert!(ready(deadline.checked_sub(tick).unwrap()));
    assert!(ready(deadline));
    assert!(!ready(deadline.checked_add(tick).unwrap()));
    assert!(ready_at(&files, keys, OLD, listing.seq + 1, deadline).is_none());
}

/// Even a correctly signed receipt can expire while the release waits for
/// the next service start. A new signed listing can still confirm its bytes.
#[test]
fn a_waiting_release_needs_a_current_signed_listing() {
    let (_dir, files) = install("issued");
    let key = TestKey::new();
    let keys = key.keys();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let current = || staged_at(&files, keys, OLD, 5);
    assert!(current().is_some());
    let entry = service_entry(NEW, b"new exe");
    let mut listing = feed(6, Some(entry.clone()));
    for issued in ["2001-02-03T00:00:00Z", "unreadable"] {
        listing.issued = issued.to_owned();
        let bytes = serde_json::to_vec(&listing).unwrap();
        std::fs::write(files.staging.join(FEED_FILE), &bytes).unwrap();
        std::fs::write(files.staging.join(SIG_FILE), key.sign(&bytes)).unwrap();
        assert!(current().is_none());
        assert_eq!(read(&files.exe), b"old exe");
        assert_eq!(read(&files.staged(NEW)), b"new exe");
    }
    let fresh = serde_json::to_vec(&feed(7, Some(entry.clone()))).unwrap();
    keep_listed(&files, OLD, Some(&entry), &fresh, &key.sign(&fresh));
    assert_eq!(
        staged_at(&files, keys, OLD, 7),
        Some((files.staged(NEW), NEW))
    );
}

/// svcfix-b3: a newer feed that still lists the staged exe byte for byte keeps it (with that
/// feed, so the newer `max_seq` still takes it) and drops any other staged exe; a feed that
/// lists other bytes, another version or no service drops what is staged.
#[test]
fn only_what_the_newest_feed_lists_stays_staged() {
    let (_dir, files) = install("keep");
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let other = files.staged(Version(2, 0, 2));
    std::fs::write(&other, b"older pick").expect("other");
    let newer = |entry: Option<ServiceEntry>| {
        let bytes = serde_json::to_vec(&feed(6, entry)).expect("json");
        let sig = key.sign(&bytes);
        (bytes, sig)
    };
    let (bytes, sig) = newer(Some(service_entry(NEW, b"new exe")));
    let listed = service_entry(NEW, b"new exe");
    keep_listed(&files, OLD, Some(&listed), &bytes, &sig);
    assert_eq!(
        staged_at(&files, key.keys(), OLD, 6),
        Some((files.staged(NEW), NEW))
    );
    assert!(!other.exists(), "only the listed exe stays");
    // fixr3-a2: still judged by the engines it was staged with, not by the newer feed's.
    let staged = ready(&files, key.keys(), OLD, 6).expect("staged");
    assert_eq!(staged.engines, staged_with());
    let changed = service_entry(NEW, b"rebuilt exe");
    let (bytes, sig) = newer(Some(changed.clone()));
    keep_listed(&files, OLD, Some(&changed), &bytes, &sig);
    assert!(!files.staged(NEW).exists(), "other bytes: dropped");
    assert!(!files.staging.join(FEED_FILE).exists());
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let (bytes, sig) = newer(None);
    keep_listed(&files, OLD, None, &bytes, &sig);
    assert!(!files.staged(NEW).exists(), "no service listed: dropped");
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let (bytes, sig) = newer(Some(listed.clone()));
    keep_listed(&files, NEW, Some(&listed), &bytes, &sig);
    assert!(!files.staged(NEW).exists(), "not above the running one");
}

/// fixr3-a1: an exe whose start probe never finished (the service stopped, crashed or lost power
/// first) has no record of it: a newer feed that lists it byte for byte drops it instead of
/// writing its feed next to it, and with a feed but no record (or one of other bytes) it is
/// never ready. Recorded, it is ready with the engines it was staged with.
#[test]
fn an_exe_whose_probe_never_finished_is_never_taken() {
    let (_dir, files) = install("unprobed");
    let key = TestKey::new();
    let entry = service_entry(NEW, b"new exe");
    let bytes = serde_json::to_vec(&feed(6, Some(entry.clone()))).expect("json");
    keep_listed(&files, OLD, Some(&entry), &bytes, &key.sign(&bytes));
    assert!(!files.staged(NEW).exists(), "dropped");
    assert!(
        !files.staging.join(FEED_FILE).exists(),
        "no feed next to it"
    );
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    std::fs::remove_file(files.probed()).expect("no record");
    assert_eq!(staged_at(&files, key.keys(), OLD, 0), None);
    let rebuilt = service_entry(NEW, b"rebuilt exe");
    passed(&files, &rebuilt, staged_with()).expect("recorded");
    assert_eq!(staged_at(&files, key.keys(), OLD, 0), None, "other bytes");
    let engines = BTreeMap::from([("xray".to_owned(), Version(26, 11, 9))]);
    passed(&files, &entry, engines.clone()).expect("recorded");
    let staged = ready(&files, key.keys(), OLD, 0).expect("probed");
    assert_eq!((staged.version, staged.engines), (NEW, engines));
    drop_staged(&files);
    assert!(!files.probed().exists(), "the record goes with the exe");
}

/// svcupd-a7 / a9 / a8: an installer's exe forgets everything the feed staged or swapped; a
/// release that does not start here is recorded as failed; a fresh exe on trial that cannot work
/// here gives its trial up and the previous exe is back.
#[test]
fn installer_refusal_and_give_up_records() {
    let (_dir, files) = install("records");
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    refuse(&files, OLD, NEW);
    assert!(failed_before(&files, NEW));
    // svcfix-b4: a release refused before it ran was never rolled back: no start reports it.
    for _ in 0..2 {
        assert_eq!(at_start(&files, OLD).expect("start"), AtStart::Normal);
    }
    assert!(failed_before(&files, NEW), "still never taken");
    forget(&files);
    assert_eq!(marker(&files), None);
    assert!(!files.staged(NEW).exists() && !files.staging.join(SIG_FILE).exists());
    let staged = files.staged(NEW);
    std::fs::write(&staged, b"new exe").expect("staged");
    swap_in(&files, &staged, OLD, NEW).expect("swapped");
    assert_eq!(at_start(&files, NEW).expect("trial"), AtStart::Trial(1));
    assert_eq!(give_up(&files).expect("given up"), OLD);
    assert_eq!(read(&files.exe), b"old exe");
    assert!(failed_before(&files, NEW));
    assert_eq!(
        at_start(&files, OLD).expect("old start"),
        AtStart::After(NEW)
    );
    assert!(failed_before(&files, NEW), "the record stays");
}

/// The engines [`stage_signed`] records the release with.
fn staged_with() -> BTreeMap<String, Version> {
    BTreeMap::from([("sing-box".to_owned(), Version(1, 14, 4))])
}

/// A signed feed and the listed exe staged in `files.staging` with `write` (a plain write, or
/// one born owned by Administrators as the service's own files are), with the record of its
/// start probe ([`staged_with`]).
fn stage_signed(
    files: &SwapFiles,
    key: &TestKey,
    write: impl Fn(&Path, &[u8]) -> std::io::Result<()>,
) {
    let entry = service_entry(NEW, b"new exe");
    let bytes = serde_json::to_vec(&feed(5, Some(entry.clone()))).expect("json");
    write(&files.staging.join(FEED_FILE), &bytes).expect("feed");
    write(&files.staging.join(SIG_FILE), key.sign(&bytes).as_bytes()).expect("sig");
    let staged = files.staged(NEW);
    let _ = std::fs::remove_file(&staged);
    write(&staged, b"new exe").expect("staged exe");
    let probed = Probed {
        version: NEW,
        sha256: entry.sha256,
        engines: staged_with(),
    };
    let record = serde_json::to_vec(&probed).expect("record");
    write(&files.probed(), &record).expect("probe record");
}

/// The staged exe runs as SYSTEM later: in a folder users can write (any temp folder) it is
/// never used, however well it verifies.
#[test]
fn a_staged_exe_users_could_change_is_never_used() {
    let dir = TempDir::new("vetted");
    let files = SwapFiles::new(&dir.path().join("vpnte-service.exe"));
    std::fs::create_dir_all(&files.staging).expect("staging");
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    assert_eq!(staged_at(&files, key.keys(), OLD, 0), None);
    let unvetted = SwapFiles::unvetted(&files.exe);
    assert_eq!(
        staged_at(&unvetted, key.keys(), OLD, 0),
        Some((files.staged(NEW), NEW))
    );
}

/// CI (elevated): a staging folder users could change is re-created admin-only before a
/// download, and an exe staged there owned by Administrators (as the service's files are) passes
/// the same vetting the swap applies.
#[test]
#[ignore = "needs elevation"]
fn elevated_the_staging_folder_is_recreated_admin_only() {
    assert!(vpnte_winnet::elevation::is_elevated(), "run elevated");
    let dir = TempDir::new("staging-acl");
    let files = SwapFiles::new(&dir.path().join("vpnte-service.exe"));
    std::fs::create_dir_all(&files.staging).expect("a planted, user-owned folder");
    assert!(!crate::sddl::path_admin_only(&files.staging));
    crate::paths::secure_dir(&files.staging).expect("re-created");
    assert!(crate::sddl::path_admin_only(&files.staging));
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| {
        let mut file = crate::sddl::create_admin_owned(path)?;
        std::io::Write::write_all(&mut file, bytes)
    });
    assert_eq!(
        staged_at(&files, key.keys(), OLD, 0),
        Some((files.staged(NEW), NEW))
    );
}

#[test]
fn matching_json_alone_does_not_prevent_signature_repair() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_dir, files) = install("repair");
    let key = TestKey::new();
    stage_signed(&files, &key, |path, bytes| std::fs::write(path, bytes));
    let entry = service_entry(NEW, b"new exe");
    let (bytes, sig) = read_local(&files.staging).unwrap();
    let sig = std::str::from_utf8(&sig).unwrap();
    let path = files.staging.join(SIG_FILE);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    keep_listed(&files, OLD, Some(&entry), &bytes, sig);
    assert!(files.staged(NEW).exists());
    assert!(ready(&files, key.keys(), OLD, 5).is_none());
    drop(held);
    for broken in [None, Some(b"stale".as_slice()), Some(&[0x41; 4097])] {
        match broken {
            Some(data) => std::fs::write(&path, data).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        assert!(ready(&files, key.keys(), OLD, 5).is_none());
        keep_listed(&files, OLD, Some(&entry), &bytes, sig);
        assert!(ready(&files, key.keys(), OLD, 5).is_some());
        assert!(ready(&files, key.keys(), OLD, 6).is_none());
    }
}

#[test]
fn unreadable_trial_records_never_authorize_removing_rollback_files() {
    use std::os::windows::fs::OpenOptionsExt;

    let (_dir, files) = install("damaged-record");
    let marker = files.marker();
    std::fs::write(files.prev(), b"rollback").unwrap();
    std::fs::write(files.failed(), b"failed").unwrap();
    let check = || {
        assert!(at_start(&files, NEW).is_err());
        assert!(settled(&files, NEW, 1).is_err());
        assert!(swap_in(&files, &files.staged(NEW), OLD, NEW).is_err());
        assert_eq!(read(&files.prev()), b"rollback");
        assert_eq!(read(&files.failed()), b"failed");
        assert_eq!(read(&files.exe), b"old exe");
        assert_eq!(read(&files.staged(NEW)), b"new exe");
    };
    std::fs::write(&marker, b"{").unwrap();
    check();

    let receipt = Marker {
        from: OLD,
        to: NEW,
        starts: 1,
    };
    let mut bytes = serde_json::to_vec(&receipt).unwrap();
    // A valid JSON prefix followed by whitespace must not bypass the byte cap.
    bytes.resize(RECEIPT_LIMIT + 1, b' ');
    std::fs::write(&marker, bytes).unwrap();
    check();

    write_marker(&files, &receipt).unwrap();
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&marker)
        .unwrap();
    check();
    drop(lock);
    assert_eq!(read_marker(&files).unwrap(), Some(receipt));
    assert!(settled(&files, NEW, 1).unwrap());
}

#[test]
fn a_following_release_preserves_the_running_trial_and_rollback() {
    let (_dir, files) = install("trial-overlap");
    swap_in(&files, &files.staged(NEW), OLD, NEW).unwrap();
    let next = Version(2, 0, 2);
    let staged = files.staged(next);
    std::fs::write(&staged, b"next exe").unwrap();
    for start in 1..=TRIAL_STARTS {
        assert_eq!(at_start(&files, NEW).unwrap(), AtStart::Trial(start));
        let receipt = read_marker(&files).unwrap().unwrap();
        assert!(!installation_settled(&files));
        refuse(&files, NEW, next);
        assert_eq!(read_marker(&files).unwrap(), Some(receipt));
        assert_eq!(
            swap_in(&files, &staged, NEW, next).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(read_marker(&files).unwrap(), Some(receipt));
        assert_eq!(read(&files.prev()), b"old exe");
        assert_eq!(read(&files.exe), b"new exe");
        assert_eq!(read(&staged), b"next exe");
    }
    assert_eq!(at_start(&files, NEW).unwrap(), AtStart::RolledBack(OLD));
    assert_eq!(at_start(&files, OLD).unwrap(), AtStart::After(NEW));
    assert!(installation_settled(&files));
    swap_in(&files, &staged, OLD, next).unwrap();
    assert_eq!(read(&files.exe), b"next exe");
    assert_eq!(read(&files.prev()), b"old exe");
}

#[test]
fn a_late_timer_cannot_settle_another_version_or_start() {
    let (_dir, files) = install("old-timer");
    let receipt = Marker {
        from: OLD,
        to: NEW,
        starts: 2,
    };
    std::fs::write(files.prev(), b"rollback").unwrap();
    write_marker(&files, &receipt).unwrap();
    assert!(!settled(&files, OLD, 2).unwrap());
    assert!(!settled(&files, NEW, 1).unwrap());
    assert_eq!(read_marker(&files).unwrap(), Some(receipt));
    assert_eq!(read(&files.prev()), b"rollback");
    assert!(settled(&files, NEW, 2).unwrap());
    assert!(!settled(&files, NEW, 2).unwrap());
    assert!(!files.prev().exists());
}

#[test]
fn failed_marker_removal_retains_the_previous_image_for_a_retry() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let (_dir, files) = install("settle-retry");
    let receipt = Marker {
        from: OLD,
        to: NEW,
        starts: TRIAL_STARTS,
    };
    write_marker(&files, &receipt).unwrap();
    std::fs::write(files.prev(), b"rollback").unwrap();
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(files.marker())
        .unwrap();
    assert_eq!(read_marker(&files).unwrap(), Some(receipt));
    assert!(settled(&files, NEW, TRIAL_STARTS).is_err());
    assert_eq!(read(&files.prev()), b"rollback");
    assert_eq!(read_marker(&files).unwrap(), Some(receipt));
    drop(lock);
    assert!(settled(&files, NEW, TRIAL_STARTS).unwrap());
    assert!(!files.prev().exists() && !files.marker().exists());
}
