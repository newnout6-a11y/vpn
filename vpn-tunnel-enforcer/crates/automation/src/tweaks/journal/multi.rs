//! Several processes on one journal (the app, its crash watcher, the next start): each one is a
//! `Journal` with its own copy and its own [`Writer`], as in production.
use std::sync::Arc;

use super::*;
use crate::test_support::TempDir;
use crate::tweaks::test_support::Fake;

const APP: Writer = Writer {
    pid: 4100,
    started: 1,
};
const NEXT: Writer = Writer {
    pid: 4200,
    started: 2,
};
const WATCHER: Writer = Writer {
    pid: 4300,
    started: 3,
};

fn var() -> Target {
    Target::Env {
        var: EnvVar::HttpProxy,
    }
}

fn sz(s: &str) -> Val {
    Val::Sz(s.into())
}

fn plan(url: &str) -> Vec<(Feature, Target, Val)> {
    vec![(Feature::SoftEnv, var(), sz(url))]
}

fn open(dir: &TempDir, me: Writer) -> Journal {
    Journal::open_as(dir.path(), no_registry, me)
}

/// The watcher rolls back what its dead app left; the next start, whose copy was read before
/// that, finds nothing left to do and writes nothing (its stale records are not replayed).
#[test]
fn a_rollback_repeated_by_another_process_changes_nothing() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Fake::with(&[(var(), sz("http://corp:8080"))]);
    open(&dir, APP)
        .apply(&fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    let next = open(&dir, NEXT);
    assert!(
        next.is_applied(Feature::SoftEnv),
        "copy read before the watcher ran"
    );

    let watcher = CheckedJournal::open(dir.path(), no_registry)
        .unwrap()
        .unwrap();
    assert_eq!(watcher.writer(), Some(APP));
    let report = watcher.rollback(&fake, &[Feature::SoftEnv]).unwrap();
    assert_eq!(report.restored, [var()]);
    assert!(!watcher.holds(&[Feature::SoftEnv]));
    drop(watcher);
    assert_eq!(fake.get(&var()), sz("http://corp:8080"));
    let writes = fake.write_count();

    let again = next.rollback(&fake, &[Feature::SoftEnv]);
    assert_eq!(again, RollbackReport::default());
    assert_eq!(fake.write_count(), writes);
    assert!(!next.is_applied(Feature::SoftEnv));
}

/// A watcher opening after a new connection must observe the new writer, not the stale one.
#[test]
fn a_checked_snapshot_identifies_the_latest_session() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Fake::with(&[(var(), sz("http://corp:8080"))]);
    open(&dir, APP)
        .apply(&fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    let next = open(&dir, NEXT);
    assert!(next.rollback(&fake, &[Feature::SoftEnv]).is_complete());
    next.apply(&fake, &plan("http://127.0.0.1:20809")).unwrap();

    let late = CheckedJournal::open(dir.path(), no_registry)
        .unwrap()
        .unwrap();
    assert_eq!(late.writer(), Some(NEXT));
    assert_eq!(fake.get(&var()), sz("http://127.0.0.1:20809"));
    assert!(late.holds(&[Feature::SoftEnv]));
}

/// Maintenance must not invent a writer for an older journal.
#[test]
fn a_checked_snapshot_keeps_missing_ownership_explicit() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Fake::with(&[(var(), Val::Absent)]);
    open(&dir, APP)
        .apply(&fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    Store::<TweakDoc>::open(dir.path())
        .update(|d| d.writer = None)
        .unwrap();
    let watcher = CheckedJournal::open(dir.path(), no_registry)
        .unwrap()
        .unwrap();
    assert_eq!(watcher.writer(), None);
    assert!(watcher.holds(&[Feature::SoftEnv]));
    assert_eq!(fake.get(&var()), sz("http://127.0.0.1:10809"));
}

/// A copy read before another process rolled back must not bring the old baseline back: the
/// value the user set after that rollback is the new session's baseline.
#[test]
fn a_stale_copy_journals_the_value_found_now() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Fake::with(&[(var(), sz("http://corp:8080"))]);
    open(&dir, APP)
        .apply(&fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    let next = open(&dir, NEXT);
    CheckedJournal::open(dir.path(), no_registry)
        .unwrap()
        .unwrap()
        .rollback(&fake, &[Feature::SoftEnv])
        .unwrap();
    fake.set(&var(), sz("http://home:3128"));

    next.apply(&fake, &plan("http://127.0.0.1:20809")).unwrap();
    assert_eq!(
        next.records(Feature::SoftEnv)[0].baseline,
        sz("http://home:3128")
    );
    assert!(next.rollback(&fake, &[Feature::SoftEnv]).is_complete());
    assert_eq!(fake.get(&var()), sz("http://home:3128"));
}

/// Two processes rolling back at the same moment: every value is restored once, nothing stays
/// journalled.
#[test]
fn simultaneous_rollbacks_restore_each_value_once() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Arc::new(Fake::with(&[(var(), sz("http://corp:8080"))]));
    open(&dir, APP)
        .apply(&*fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    let before = fake.write_count();
    let (watcher, next) = (open(&dir, WATCHER), open(&dir, NEXT));
    let other = fake.clone();
    let thread = std::thread::spawn(move || watcher.rollback(&*other, &[Feature::SoftEnv]));
    next.rollback(&*fake, &[Feature::SoftEnv]);
    thread.join().unwrap();

    assert_eq!(fake.write_count(), before + 1);
    assert_eq!(fake.get(&var()), sz("http://corp:8080"));
    assert!(!open(&dir, NEXT).is_applied(Feature::SoftEnv));
}

/// Dropping records outside the allow-list at open is housekeeping: the journal stays the app's.
#[test]
fn housekeeping_at_open_keeps_the_writer() {
    let dir = TempDir::new("tweaks-multi");
    let fake = Fake::with(&[(var(), Val::Absent)]);
    open(&dir, APP)
        .apply(&fake, &plan("http://127.0.0.1:10809"))
        .unwrap();
    let foreign = Record {
        feature: Feature::BrowserWebRtc,
        target: Target::Reg {
            hive: RegHive::Hkcu,
            key: r"Software\Policies\Example".into(),
            name: "Value".into(),
        },
        baseline: Val::Absent,
        applied: Val::Dword(1),
        previous_owned: None,
        created: false,
    };
    Store::<TweakDoc>::open(dir.path())
        .update(|d| d.records.push(foreign))
        .unwrap();
    let cleaned = open(&dir, WATCHER);
    assert!(!cleaned.is_applied(Feature::BrowserWebRtc));
    let watcher = CheckedJournal::open(dir.path(), no_registry)
        .unwrap()
        .unwrap();
    assert_eq!(watcher.writer(), Some(APP));
    assert!(
        watcher
            .rollback(&fake, &[Feature::SoftEnv])
            .unwrap()
            .is_complete()
    );
    assert_eq!(fake.get(&var()), Val::Absent);
}
