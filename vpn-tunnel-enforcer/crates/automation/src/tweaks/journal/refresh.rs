//! Interrupt the real two-phase apply at a write boundary and reopen its on-disk journal.
//! Only the OS values are fake. No registry, real proxy or user config is touched.
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::test_support::TempDir;
use crate::tweaks::test_support::{Fake, corporate};
use crate::tweaks::{env, sysproxy};
use vpnte_base::types::ProxyKind;
use vpnte_core::net::HostPort;

const BOTH: &[Feature] = &[Feature::SoftProxy, Feature::SoftEnv];

fn plan(port: u16) -> Vec<(Feature, Target, Val)> {
    let addr = HostPort::new("127.0.0.1", port).unwrap();
    let list = sysproxy::Bypass {
        proxy_override: vec![format!("app-{port}.example")],
        no_proxy: vec![format!("app-{port}.example")],
    };
    let config = sysproxy::applied_with(&addr, &list);
    let mut plan = vec![(
        Feature::SoftProxy,
        Target::SystemProxy,
        sysproxy::encode(&config),
    )];
    plan.extend(env::plan_with(&addr, ProxyKind::Http, &list));
    plan
}

fn machine() -> Fake {
    Fake::with(&[
        (Target::SystemProxy, sysproxy::encode(&corporate())),
        (
            Target::Env {
                var: EnvVar::HttpProxy,
            },
            Val::ExpandSz("http://%COMPANY%:3128".into()),
        ),
    ])
}

struct Interrupted;

struct Interrupt<'a> {
    sys: &'a Fake,
    index: AtomicUsize,
    completed: usize,
}

impl Backend for Interrupt<'_> {
    fn read(&self, t: &Target) -> io::Result<Val> {
        self.sys.read(t)
    }
    fn write(&self, t: &Target, v: &Val) -> io::Result<bool> {
        let i = self.index.fetch_add(1, Ordering::SeqCst);
        if i == self.completed {
            panic_any(Interrupted);
        }
        let written = self.sys.write(t, v)?;
        if i + 1 == self.completed && i + 1 == 5 {
            panic_any(Interrupted);
        }
        Ok(written)
    }
    fn prune(&self, t: &Target) -> io::Result<()> {
        self.sys.prune(t)
    }
}

fn open(dir: &TempDir) -> Journal {
    Journal::open(dir.path(), no_registry)
}

fn interrupt(dir: &TempDir, sys: &Fake, port: u16, completed: usize) {
    let crash = Interrupt {
        sys,
        index: AtomicUsize::new(0),
        completed,
    };
    let journal = open(dir);
    let stopped = catch_unwind(AssertUnwindSafe(|| journal.apply(&crash, &plan(port))));
    assert!(
        stopped.is_err_and(|e| e.is::<Interrupted>()),
        "the requested boundary was not reached"
    );
}

#[test]
fn every_interrupted_refresh_prefix_restores_the_original_proxy_and_types() {
    for completed in 0..=5 {
        let dir = TempDir::new("refresh-prefix");
        let sys = machine();
        open(&dir).apply(&sys, &plan(1080)).unwrap();
        interrupt(&dir, &sys, 1081, completed);
        let reopened = open(&dir);
        let before = machine();
        let report = reopened.rollback(&sys, BOTH);
        assert!(report.is_complete());
        assert_eq!(
            report.restored.len(),
            5,
            "after {completed} writes: {report:?}"
        );
        for (_, target, _) in plan(1081) {
            assert_eq!(
                sys.get(&target),
                before.get(&target),
                "after {completed}: {target:?}"
            );
        }
        assert_eq!(open(&dir).rollback(&sys, BOTH), RollbackReport::default());
    }
}

#[test]
fn two_interrupted_refreshes_keep_the_last_proven_values_only() {
    let dir = TempDir::new("refresh-nested");
    let sys = machine();
    open(&dir).apply(&sys, &plan(1080)).unwrap();
    interrupt(&dir, &sys, 1081, 2);
    interrupt(&dir, &sys, 1082, 1);
    let report = open(&dir).rollback(&sys, BOTH);
    assert_eq!(report.restored.len(), 5);
    for (_, target, _) in plan(1082) {
        assert_eq!(sys.get(&target), machine().get(&target));
    }
}

#[test]
fn a_foreign_value_before_or_after_interruption_is_not_owned() {
    for before in [true, false] {
        let dir = TempDir::new("refresh-owned");
        let sys = machine();
        open(&dir).apply(&sys, &plan(1080)).unwrap();
        // Another program also uses a loopback proxy. Shape alone is never proof.
        let (_, target, other) = plan(9090).remove(0);
        if before {
            sys.set(&target, other.clone());
        }
        interrupt(&dir, &sys, 1081, 0);
        if !before {
            sys.set(&target, other.clone());
        }
        let report = open(&dir).rollback(&sys, BOTH);
        assert_eq!(report.kept_user_value, vec![target.clone()]);
        assert_eq!(sys.get(&target), other);
        assert_eq!(report.restored.len(), 4);
    }
}

#[test]
fn successful_refresh_no_longer_owns_the_previous_endpoint() {
    let dir = TempDir::new("refresh-finish");
    let sys = machine();
    open(&dir).apply(&sys, &plan(1080)).unwrap();
    open(&dir).apply(&sys, &plan(1081)).unwrap();
    let path = dir.path().join(TweakDoc::FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("previousOwned"));
    let (_, target, old) = plan(1080).remove(0);
    sys.set(&target, old.clone());
    let report = open(&dir).rollback(&sys, BOTH);
    assert_eq!(report.kept_user_value, vec![target.clone()]);
    assert_eq!(sys.get(&target), old);
}

#[test]
fn malformed_prior_proof_does_not_invalidate_the_normal_record() {
    let dir = TempDir::new("refresh-compat");
    let sys = machine();
    open(&dir).apply(&sys, &plan(1080)).unwrap();
    let path = dir.path().join(TweakDoc::FILE);
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    data["records"][0]["previousOwned"] = serde_json::json!({"t":"unknown"});
    std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    assert_eq!(open(&dir).rollback(&sys, BOTH).restored.len(), 5);
    assert_eq!(
        sys.get(&Target::SystemProxy),
        sysproxy::encode(&corporate())
    );
}

/// Optional evidence never extends cleanup authority to unrelated targets.
#[test]
fn previous_ownership_is_not_an_authority_for_other_features() {
    let dir = TempDir::new("refresh-scoped");
    let sys = machine();
    let target = Target::Git {
        key: GitKey::HttpProxy,
    };
    let other = Val::Text("http://user.example:1080".into());
    let record = Record {
        target: target.clone(),
        feature: Feature::DevGit,
        baseline: Val::Absent,
        applied: Val::Text("http://127.0.0.1:1081".into()),
        previous_owned: Some(other.clone()),
        created: false,
    };
    Store::<TweakDoc>::open(dir.path())
        .update(|doc| doc.records.push(record))
        .unwrap();
    sys.set(&target, other.clone());
    let report = open(&dir).rollback(&sys, &[Feature::DevGit]);
    assert_eq!(report.kept_user_value, vec![target.clone()]);
    assert_eq!(sys.get(&target), other);
    assert_eq!(sys.write_count(), 0);
}

/// A backend can report an error *after* applying a value, then reject the
/// compensating write before or after changing it. Both endpoints are ours.
struct FailedUndo<'a> {
    sys: &'a Fake,
    fail_before_undo_write: bool,
    calls: AtomicUsize,
}

impl Backend for FailedUndo<'_> {
    fn read(&self, t: &Target) -> io::Result<Val> {
        self.sys.read(t)
    }
    fn write(&self, t: &Target, v: &Val) -> io::Result<bool> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 || !self.fail_before_undo_write {
            self.sys.write(t, v)?;
        }
        Err(io::Error::other("simulated write failure"))
    }
    fn prune(&self, t: &Target) -> io::Result<()> {
        self.sys.prune(t)
    }
}

#[test]
fn failed_compensation_retains_proof_of_both_possible_owned_endpoints() {
    for fail_before_undo_write in [true, false] {
        let dir = TempDir::new("refresh-compensation");
        let sys = machine();
        open(&dir).apply(&sys, &plan(1080)).unwrap();
        let failure = FailedUndo {
            sys: &sys,
            calls: AtomicUsize::new(0),
            fail_before_undo_write,
        };
        assert!(open(&dir).apply(&failure, &plan(1081)).is_err());
        assert_eq!(failure.calls.load(Ordering::SeqCst), 2);
        let port = if fail_before_undo_write { 1081 } else { 1080 };
        assert_eq!(sys.get(&Target::SystemProxy), plan(port)[0].2);
        let report = open(&dir).rollback(&sys, BOTH);
        assert_eq!(report.restored.len(), 5);
        assert_eq!(
            sys.get(&Target::SystemProxy),
            sysproxy::encode(&corporate())
        );
    }
}
