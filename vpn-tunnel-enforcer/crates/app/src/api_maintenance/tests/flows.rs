//! The actions over a throw-away backend and a fake tunnel: guards, refusals and the repair.
//! The repair runs over a fake host: no test scans or stops a real process.
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{KillSwitchLevel, Verdict, now_ms};
use vpnte_base::{AppResult, ErrorKind, Msg};
use vpnte_cleanup::legacy::{CleanupMarker, Context, Run};
use vpnte_core::store::Store;
use vpnte_tunnel::fsm::{Transition, TunnelSnapshot, TunnelState};
use vpnte_ui::maintenance::{
    DiagCategory, DiagItem, HealthSample, KillSwitchState, MaintenanceApi, MaintenanceState,
    ProtectionView, RepairStep, StepOutcome, StepState, SystemReport, TunnelPhase,
};
use vpnte_winnet::process::{OwnedProc, SweepReport};

use crate::api_maintenance::repair::{ENGINE_NAMES, filters_step};
use crate::api_maintenance::report::{LEGACY_NETWORK, LEGACY_UNCHECKED};
use crate::api_maintenance::{MaintenanceService, RepairHost, Shared};
use crate::api_settings::test_support::{FakeTunnel, TempDir, backend};

mod lists;
mod verification;

/// Records what the repair asked of the machine.
#[derive(Default)]
struct FakeHost {
    live_measurements: AtomicBool,
    reads: AtomicUsize,
    hook: Mutex<Option<MeasureHook>>,
    hold_post: AtomicBool,
    reached_post: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    legacy_runs: AtomicUsize,
    sweeps: Mutex<Vec<(Vec<PathBuf>, Vec<String>)>>,
}

type MeasureHook = fn(usize, &Shared, &mut HealthSample) -> AppResult<()>;

#[async_trait::async_trait]
impl RepairHost for FakeHost {
    async fn measure(&self, shared: &Shared) -> AppResult<HealthSample> {
        let n = self.reads.fetch_add(1, Ordering::SeqCst);
        if n == 1 && self.hold_post.load(Ordering::SeqCst) {
            self.reached_post.notify_one();
            self.resume.notified().await;
        }
        if self.live_measurements.load(Ordering::SeqCst) {
            return crate::api_maintenance::WindowsHost.measure(shared).await;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut sample = HealthSample {
            report: SystemReport {
                ran_at: now_ms(),
                items: vec![DiagItem {
                    id: "fixture".into(),
                    category: DiagCategory::Network,
                    label: Msg::new("fixture.label"),
                    verdict: Some(Verdict::Ok),
                    value: Msg::new("fixture.value"),
                    details: Vec::new(),
                    notes: Vec::new(),
                }],
            },
            protection: ProtectionView {
                idle: true,
                ..ProtectionView::default()
            },
        };
        if let Some(hook) = *self.hook.lock() {
            hook(n, shared, &mut sample)?;
        }
        Ok(sample)
    }

    fn legacy(&self, _marker: &Store<CleanupMarker>, _ctx: &Context) -> AppResult<Run> {
        self.legacy_runs.fetch_add(1, Ordering::SeqCst);
        Ok(Run::NotDue)
    }

    fn sweep(&self, images: &[PathBuf], names: &[&str]) -> AppResult<SweepReport> {
        let names = names.iter().map(|n| (*n).to_owned()).collect();
        self.sweeps.lock().push((images.to_vec(), names));
        Ok(SweepReport {
            stopped: vec![OwnedProc {
                pid: 4242,
                path: images[0].clone(),
            }],
            ..SweepReport::default()
        })
    }
}

struct Rig {
    _dir: TempDir,
    tunnel: Arc<FakeTunnel>,
    host: Arc<FakeHost>,
    shared: Arc<Shared>,
    api: MaintenanceService,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.shared.backend.shutdown.cancel();
    }
}

fn rig(name: &str) -> Rig {
    let dir = TempDir::new(&format!("maint-{name}"));
    let tunnel = FakeTunnel::new(false);
    let host = Arc::new(FakeHost::default());
    let backend = backend(&dir, tunnel.clone());
    // Only the explicit live test below may fetch from the public repositories.
    backend
        .settings
        .update(|s| s.smart_ru_split = false)
        .unwrap();
    let shared = Shared::start(
        backend,
        host.clone(),
        None,
        None,
        crate::svc_tunnel::scope::RunScope::default(),
    );
    Rig {
        _dir: dir,
        tunnel,
        host,
        api: MaintenanceService(shared.clone()),
        shared,
    }
}

fn set_tunnel(tunnel: &FakeTunnel, state: TunnelState, transition: Option<Transition>) {
    tunnel.snapshot.send_replace(TunnelSnapshot {
        state,
        transition,
        ..TunnelSnapshot::default()
    });
}

fn refusal_key(result: AppResult<impl std::fmt::Debug>) -> (ErrorKind, String) {
    let err = result.expect_err("refused");
    (err.kind, err.user_msg().key.into_owned())
}

/// AT-00-007: every mutation is refused while the tunnel connects (nothing is changed).
#[tokio::test]
async fn mutations_wait_for_a_settled_tunnel() {
    let r = rig("busy");
    set_tunnel(
        &r.tunnel,
        TunnelState::Disconnected,
        Some(Transition::Connecting),
    );
    let busy = (ErrorKind::Conflict, "app.maintenance.tunnelBusy".to_owned());
    assert_eq!(refusal_key(r.api.repair().await), busy);
    assert_eq!(refusal_key(r.api.delete_legacy_data().await), busy);
    assert_eq!(
        refusal_key(r.api.set_aside_corrupt("profiles".into()).await),
        busy
    );
    assert_eq!(refusal_key(r.api.restart_capture().await), busy);
    assert_eq!(refusal_key(r.api.retry_secrets_import().await), busy);
    assert!(!r.shared.state.borrow().repair.running);
    assert!(r.host.sweeps.lock().is_empty());
}

/// The repair needs a tunnel without a session.
#[tokio::test]
async fn repair_is_refused_during_a_session() {
    let r = rig("session");
    set_tunnel(&r.tunnel, TunnelState::Connected, None);
    r.tunnel.open_session(1);
    assert_eq!(
        refusal_key(r.api.repair().await),
        (
            ErrorKind::Conflict,
            "app.maintenance.repair.disconnectFirst".to_owned()
        )
    );
    assert_eq!(r.host.legacy_runs.load(Ordering::SeqCst), 0);
}

/// NOADMIN §0 / AT-03-007: without the service, filters are refused; an unknown inventory
/// is not an administrator request. Our own stale engines are still swept under the
/// resources dir only, sing-box first. The final view is the one published last.
#[tokio::test]
async fn unelevated_repair_refuses_privileged_steps_and_sweeps_engines() {
    let r = rig("repair");
    let view = r.api.repair().await.expect("repair ran");
    assert!(!view.running);
    assert_eq!(r.host.reads.load(Ordering::SeqCst), 2);
    assert!(view.evidence.as_ref().unwrap().after.is_ok());
    let via_service = StepOutcome::blocked(Msg::new("app.maintenance.repair.viaService"));
    assert_eq!(
        view.steps[0],
        (RepairStep::Filters, StepState::Done(via_service))
    );
    assert_eq!(
        view.steps[1],
        (
            RepairStep::Legacy,
            StepState::Unverified(Msg::new(LEGACY_UNCHECKED))
        )
    );
    let StepState::Done(engines) = &view.steps[2].1 else {
        panic!("engines step not finished: {:?}", view.steps[2]);
    };
    assert!(engines.success);
    assert_eq!(
        engines.message,
        Some(Msg::new("winnet.process.sweep.stopped").arg("count", 1))
    );
    assert_eq!(
        r.host.legacy_runs.load(Ordering::SeqCst),
        0,
        "cleanup needs elevation"
    );
    let sweeps = r.host.sweeps.lock().clone();
    assert_eq!(sweeps.len(), 1);
    assert_eq!(
        sweeps[0].0,
        ENGINE_NAMES.map(|name| r.shared.backend.dirs.resources.join(name))
    );
    assert_eq!(sweeps[0].1, ENGINE_NAMES.map(str::to_owned).to_vec());
    assert!(
        matches!(&view.steps[3], (RepairStep::SmartRu, StepState::Disabled(reason))
        if reason.key == "app.maintenance.smartRu.off")
    );
    assert!(!r.shared.backend.dirs.cache.join("rulesets").exists());
    assert_eq!(r.shared.state.borrow().repair, view);
}

#[tokio::test]
async fn legacy_repair_follows_machine_evidence_not_the_per_user_marker() {
    fn inventory(sample: &mut HealthSample, verdict: Verdict, key: &'static str) {
        let mut row = sample.report.items[0].clone();
        row.id = LEGACY_NETWORK.into();
        row.category = DiagCategory::App;
        row.verdict = Some(verdict);
        row.value = Msg::new(key);
        sample.report.items.push(row);
    }
    let r = rig("repair-inventory");
    let marker = &r.shared.backend.cleanup;
    const ADMIN: &str = "ui.maintenance.steps.legacyNeedsAdmin";
    const CLEAN: &str = "app.maintenance.legacy.clean";
    *r.host.hook.lock() = Some(|_, _, sample| {
        inventory(sample, Verdict::Warn, ADMIN);
        Ok(())
    });
    assert_eq!(
        r.api.repair().await.unwrap().steps[1].1,
        StepState::Done(StepOutcome::blocked(Msg::new(ADMIN)))
    );
    marker.update(|m| m.attempts = 1).unwrap();
    *r.host.hook.lock() = Some(|_, _, sample| {
        inventory(sample, Verdict::Ok, CLEAN);
        Ok(())
    });
    assert_eq!(
        r.api.repair().await.unwrap().steps[1].1,
        StepState::Done(StepOutcome {
            message: Some(Msg::new(CLEAN)),
            ..StepOutcome::done(Vec::new())
        })
    );
    marker.update(|m| m.completed_at = Some(now_ms())).unwrap();
    *r.host.hook.lock() = None;
    assert_eq!(
        r.api.repair().await.unwrap().steps[1].1,
        StepState::Unverified(Msg::new(LEGACY_UNCHECKED))
    );
    *r.host.hook.lock() = Some(|n, _, sample| {
        if n.is_multiple_of(2) {
            inventory(sample, Verdict::Ok, CLEAN);
        } else {
            inventory(
                sample,
                Verdict::NotChecked,
                "app.maintenance.repair.legacyDeferred",
            );
        }
        Ok(())
    });
    assert_eq!(
        r.api.repair().await.unwrap().steps[1].1,
        StepState::Unverified(Msg::new("app.maintenance.repair.legacyDeferred"))
    );
    assert_eq!(marker.read(|m| m.attempts), 1);
    assert_eq!(r.host.legacy_runs.load(Ordering::SeqCst), 0);
}

/// An engine appeared after the page checked the phase but before a blocking
/// worker was scheduled. Neither a logical session nor a runtime alone is safe.
#[tokio::test]
async fn queued_repair_rechecks_idle_before_sweeping() {
    for logical in [true, false] {
        let r = rig("repair-recheck");
        let sweep = crate::api_maintenance::repair::engines(&r.shared);
        tokio::pin!(sweep);
        assert!(futures_util::poll!(&mut sweep).is_pending());
        if logical {
            r.tunnel.open_session(2);
        } else {
            r.tunnel.status.send_modify(|status| status.running = true);
        }
        assert_eq!(
            sweep.await,
            StepOutcome::blocked(Msg::new("app.maintenance.repair.disconnectFirst"))
        );
        assert!(r.host.sweeps.lock().is_empty());
    }
}

/// A key health check runs probe engines from the same folder: the sweep waits for it.
#[tokio::test]
async fn engine_sweep_waits_for_a_server_check() {
    use vpnte_core::ops::{FeatureKind, RunOpts};
    let r = rig("probes");
    let ops = r.shared.backend.ops.clone();
    let release = CancellationToken::new();
    let hold = release.clone();
    let check = tokio::spawn(async move {
        ops.run(
            FeatureKind::HealthCheck,
            RunOpts::default(),
            move |_lease| async move {
                hold.cancelled().await;
                Ok(())
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while !r
            .shared
            .backend
            .ops
            .is_busy(FeatureKind::HealthCheck.as_str())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("health check registered");
    let view = r.api.repair().await.expect("repair ran");
    assert_eq!(
        view.steps[2].1,
        StepState::Done(StepOutcome::blocked(Msg::new(
            "app.maintenance.repair.checkRunning"
        )))
    );
    assert!(r.host.sweeps.lock().is_empty());
    release.cancel();
    let _ = check.await;
}

/// Both saved and active Always policies are outside the scope of automatic repair.
#[tokio::test]
async fn strict_filters_are_kept_by_the_repair() {
    let tunnel = FakeTunnel::new(false);
    *tunnel.level.lock() = KillSwitchLevel::Strict;
    tunnel.always.store(true, Ordering::Relaxed);
    assert_eq!(
        filters_step(true, tunnel.as_ref()).await,
        StepOutcome::blocked(Msg::new("app.maintenance.repair.strictKept"))
    );
    tunnel.always.store(false, Ordering::Relaxed);
    assert_eq!(
        filters_step(true, tunnel.as_ref()).await,
        StepOutcome::blocked(Msg::new("app.maintenance.repair.strictKept")),
        "a dormant strict preference is not a reset request"
    );
    *tunnel.level.lock() = KillSwitchLevel::Standard;
    assert!(
        filters_step(true, tunnel.as_ref()).await.blocked,
        "fake has no WFP"
    );
    // No filters reachable here (no service, unelevated): said as the service's, calmly.
    assert_eq!(
        filters_step(false, tunnel.as_ref()).await,
        StepOutcome::blocked(Msg::new("app.maintenance.repair.viaService"))
    );
    assert!(tunnel.filter_actions.lock().is_empty());
}

#[tokio::test]
async fn evidence_filter_repair_needs_a_real_before_and_after_read() {
    use vpnte_winnet::wfp::{Conn, FilterCleanup, KillSwitchState as State, ProtectionStatus};
    let read = |dynamic| ProtectionStatus {
        level: KillSwitchLevel::Off,
        conn: Conn::Disconnected,
        kill_switch: State::Off,
        last_error: None,
        leak_protection_active: false,
        dynamic_filters: dynamic,
        persistent_filters: Some(0),
        sublayer_weight: None,
        bfe_running: Some(true),
        last_verified: Some(1),
        skipped_exceptions: Vec::new(),
        windows_firewall_outbound_block: None,
        hyperv_switch_present: None,
    };
    for before in [
        read(None),
        ProtectionStatus {
            level: KillSwitchLevel::Strict,
            ..read(Some(3))
        },
        ProtectionStatus {
            conn: Conn::Dropped,
            ..read(Some(3))
        },
        ProtectionStatus {
            bfe_running: None,
            ..read(Some(3))
        },
        ProtectionStatus {
            persistent_filters: None,
            ..read(Some(3))
        },
    ] {
        let tunnel = FakeTunnel::new(true);
        tunnel.filter_reads.lock().push_back(before);
        assert!(filters_step(true, tunnel.as_ref()).await.blocked);
        assert!(tunnel.filter_actions.lock().is_empty());
    }
    let clean = FakeTunnel::new(true);
    clean.filter_reads.lock().push_back(read(Some(0)));
    assert_eq!(
        filters_step(true, clean.as_ref()).await,
        StepOutcome::done(Vec::new())
    );
    assert!(clean.filter_actions.lock().is_empty());
    for remaining in [Some(1), None, Some(0)] {
        let tunnel = FakeTunnel::new(true);
        tunnel
            .filter_reads
            .lock()
            .extend([read(Some(1)), read(remaining)]);
        let result = filters_step(true, tunnel.as_ref()).await;
        assert_eq!(result.success, remaining == Some(0));
        assert!(tunnel.filter_reads.lock().is_empty());
        assert_eq!(
            *tunnel.filter_actions.lock(),
            [FilterCleanup::RepairIdle {
                expected: KillSwitchLevel::Off
            }]
        );
    }
}

#[tokio::test]
async fn uncertain_session_blocks_every_automatic_mutation() {
    let r = rig("repair-unknown");
    set_tunnel(&r.tunnel, TunnelState::Unknown, None);
    assert_eq!(
        refusal_key(r.api.repair().await).1,
        "app.maintenance.repair.unknownSession"
    );
    assert!(r.tunnel.filter_actions.lock().is_empty());
    assert!(r.host.sweeps.lock().is_empty());
}

/// Unelevated without the service, the read-back says the protection acts through the system
/// proxy (calm, not a failure) and is published.
#[tokio::test]
async fn unelevated_protection_read_back_is_published() {
    let r = rig("protection");
    let view = r.api.verify_protection().await.expect("read back");
    assert_eq!(view.kill_switch, KillSwitchState::ProxyOnly);
    assert_eq!(view.last_verified, None);
    assert_eq!(r.shared.state.borrow().protection.as_ref(), Some(&view));
    r.tunnel.service.store(true, Ordering::Relaxed);
    let missing = r
        .api
        .verify_protection()
        .await
        .expect("missing helper read");
    assert_eq!(
        missing.kill_switch,
        KillSwitchState::Failed(Msg::new("app.maintenance.protection.unreadable"))
    );
    assert_eq!(missing.persistent_filters, None);
    assert_eq!(missing.last_verified, None);
}

/// Unavailable features answer honestly: capture is not in this version, the key re-import does
/// not exist, unknown documents are refused.
#[tokio::test]
async fn unavailable_actions_say_so() {
    let r = rig("unavailable");
    assert_eq!(
        refusal_key(r.api.restart_capture().await),
        (
            ErrorKind::Conflict,
            "app.maintenance.capture.unavailable".to_owned()
        )
    );
    assert_eq!(
        refusal_key(r.api.retry_secrets_import().await),
        (
            ErrorKind::Conflict,
            "app.maintenance.legacy.retryUnavailable".to_owned()
        )
    );
    assert_eq!(
        refusal_key(r.api.set_aside_corrupt("rules".into()).await),
        (
            ErrorKind::Validation,
            "app.maintenance.legacy.unknownStore".to_owned()
        )
    );
    // Packet capture is not in this version, elevated or not: said as such, never as «install
    // the service» or «run as administrator» (p-noadmin-ui).
    let state = r.shared.state.borrow().clone();
    assert_eq!(
        state.capture.warnings,
        vec![Msg::new("app.maintenance.capture.unavailable")]
    );
}

/// Neither a held block nor an open session without a runtime is a Soft capture.
/// Refuse before starting real diagnostics. A pre-cancelled request never starts work.
#[tokio::test]
async fn diagnostics_require_a_current_run_and_honour_pre_cancel() {
    let r = rig("observation");
    set_tunnel(&r.tunnel, TunnelState::Blocked, None);
    r.tunnel.open_session(1);
    let missing = (
        ErrorKind::Conflict,
        "app.maintenance.selfTest.needsSession".to_owned(),
    );
    assert_eq!(
        refusal_key(r.api.routing_self_test(CancellationToken::new()).await),
        missing
    );
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        r.api.leak_self_test(cancel.clone()).await.unwrap_err().kind,
        ErrorKind::Cancelled
    );
    assert_eq!(
        r.api
            .routing_self_test(cancel.clone())
            .await
            .unwrap_err()
            .kind,
        ErrorKind::Cancelled
    );
    assert_eq!(
        r.api.check_network(cancel.clone()).await.unwrap_err().kind,
        ErrorKind::Cancelled
    );
    assert_eq!(
        r.api.system_report(cancel).await.unwrap_err().kind,
        ErrorKind::Cancelled
    );
    assert!(!r.shared.state.borrow().network.running);
    assert!(r.shared.last_report.lock().is_none());
}

/// The projection follows the tunnel: a transition is published as busy, then off again.
#[tokio::test]
async fn tunnel_phase_is_projected() {
    let r = rig("phase");
    let mut rx = r.api.state();
    set_tunnel(
        &r.tunnel,
        TunnelState::Disconnected,
        Some(Transition::Connecting),
    );
    wait_phase(&mut rx, TunnelPhase::Busy).await;
    set_tunnel(&r.tunnel, TunnelState::Disconnected, None);
    wait_phase(&mut rx, TunnelPhase::Off).await;
}

async fn wait_phase(rx: &mut watch::Receiver<MaintenanceState>, want: TunnelPhase) {
    let reached = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| s.tunnel == want))
        .await
        .expect("projected in time")
        .is_ok();
    assert!(reached, "state channel open");
}

/// Throw-away data and old-data folders under %TEMP%.
fn dirs(name: &str) -> (TempDir, vpnte_core::paths::DataDirs) {
    let dir = TempDir::new(&format!("maint-legacy-{name}"));
    let dirs =
        vpnte_core::paths::DataDirs::new(dir.0.join("data"), dir.0.join("old"), dir.0.join("res"));
    std::fs::create_dir_all(&dirs.root).expect("data dir");
    std::fs::create_dir_all(&dirs.legacy_electron).expect("old dir");
    (dir, dirs)
}

/// The old data directory goes only after the import finished, only when it is recognisably
/// the old app's folder, never when it overlaps the new data dir; a missing one is done.
#[test]
fn old_data_directory_is_removed_only_when_safe() {
    use crate::api_maintenance::legacy::remove_old_dir;
    let (_tmp, dirs) = dirs("guards");
    std::fs::write(dirs.legacy_electron.join("notes.txt"), "user file").expect("file");
    let pending = remove_old_dir(&dirs).expect_err("import not finished");
    assert_eq!(
        pending.user_msg().key,
        "app.maintenance.legacy.importPending"
    );
    let write =
        |text: &str| std::fs::write(dirs.root.join("migration.json"), text).expect("marker");
    for bad in ["{", "{}", r#"{"locked":0}"#, &" ".repeat(65_537)] {
        write(bad);
        assert_eq!(
            remove_old_dir(&dirs)
                .expect_err("not a receipt")
                .user_msg()
                .key,
            "app.maintenance.legacy.importPending"
        );
    }
    let mut previous = serde_json::json!({
        "schemaVersion": 1, "source": "electron", "locked": 2, "dropped": 0,
        "imported": {"settings.json":1}, "importedAt": vpnte_base::types::now_ms()
    });
    write(&previous.to_string());
    let keys = remove_old_dir(&dirs).expect_err("keys still in the old files");
    assert_eq!(keys.user_msg().key, "app.maintenance.legacy.keysPending");
    previous["locked"] = serde_json::json!(0);
    write(&previous.to_string());
    let foreign = remove_old_dir(&dirs).expect_err("not the old app's folder");
    assert_eq!(foreign.kind, ErrorKind::Validation);
    assert!(
        dirs.legacy_electron.join("notes.txt").exists(),
        "nothing deleted"
    );

    std::fs::write(dirs.legacy_electron.join("Local State"), "{}").expect("key file");
    assert!(
        remove_old_dir(&dirs).is_err(),
        "a key file alone proves no import"
    );
    std::fs::write(dirs.legacy_electron.join("settings.json"), "{}").expect("old settings");
    previous["importedAt"] = serde_json::json!(vpnte_base::types::now_ms());
    write(&previous.to_string());
    assert!(remove_old_dir(&dirs).is_err(), "no destination exists");
    std::fs::write(
        dirs.root.join("settings.json"),
        r#"{"schemaVersion":1,"locale":"en"}"#,
    )
    .unwrap();
    previous["imported"]["settings.json"] = serde_json::json!(0);
    write(&previous.to_string());
    assert!(
        remove_old_dir(&dirs).is_err(),
        "receipt did not import these settings"
    );
    previous["imported"]["settings.json"] = serde_json::json!(1);
    previous["unresolvedTweaks"] = serde_json::json!(1);
    write(&previous.to_string());
    assert!(
        remove_old_dir(&dirs).is_err(),
        "no journal confirms old proxy resolution"
    );
    previous["unresolvedTweaks"] = serde_json::json!(0);
    write(&previous.to_string());
    let folder = dirs.legacy_electron.join("browser-hardening");
    std::fs::create_dir(&folder).unwrap();
    let manifest = folder.join("latest-browser-hardening.json");
    std::fs::write(&manifest, "{}").unwrap();
    assert!(
        remove_old_dir(&dirs).is_err(),
        "unverified browser recovery data"
    );
    assert!(manifest.is_file());
    std::fs::remove_file(manifest).unwrap();
    remove_old_dir(&dirs).expect("removed");
    assert!(!dirs.legacy_electron.exists());
    remove_old_dir(&dirs).expect("already gone is fine");

    let mut nested = dirs.clone();
    nested.legacy_electron = dirs.root.join("old");
    std::fs::create_dir_all(&nested.legacy_electron).expect("nested");
    std::fs::write(nested.legacy_electron.join("Local State"), "{}").expect("key file");
    let overlap = remove_old_dir(&nested).expect_err("inside the data dir");
    assert_eq!(overlap.kind, ErrorKind::Validation);
    let mut parent = dirs.clone();
    parent.legacy_electron = dirs.root.parent().expect("parent").to_path_buf();
    assert_eq!(
        remove_old_dir(&parent).expect_err("parent of data").kind,
        ErrorKind::Validation
    );
    // The new data folder in another spelling: never old data, even with a `settings.json`.
    std::fs::write(dirs.root.join("settings.json"), "{}").expect("new settings");
    let mut same = dirs.clone();
    same.legacy_electron = PathBuf::from(dirs.root.to_string_lossy().to_uppercase());
    assert_eq!(
        remove_old_dir(&same).expect_err("the new data dir").kind,
        ErrorKind::Validation
    );
    assert!(dirs.root.join("migration.json").exists());
    assert!(dirs.root.join("settings.json").exists());
}

/// A second export while the first one's Save dialog is still open is refused before a second
/// dialog opens (the busy check used to see only a running pack); the claim is released again.
#[tokio::test]
async fn a_second_export_is_refused_while_the_first_asks_where_to_save() {
    use crate::api_maintenance::export::ExportClaim;

    let r = rig("export-twice");
    let first = ExportClaim::take(r.shared.clone()).expect("the first export claims it");
    assert_eq!(
        refusal_key(r.api.export_diagnostics(CancellationToken::new()).await),
        (ErrorKind::Conflict, "core.ops.busy".to_owned())
    );
    drop(first);
    assert!(
        ExportClaim::take(r.shared.clone()).is_some(),
        "the claim is released with its holder"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_and_maintenance_share_progress_and_the_dialog_claim() {
    use crate::api_maintenance::export::ExportClaim;
    use vpnte_ui::settings::SettingsApi;
    let r = rig("settings-zip");
    let settings = crate::api_settings::test_support::with_maintenance(
        r.shared.backend.clone(),
        r.api.clone(),
    );
    let mut state = settings.state();
    let _claim = ExportClaim::take(r.shared.clone()).expect("one shared Save dialog");
    let err = settings
        .export_diagnostics()
        .await
        .expect_err("must not open a second dialog");
    assert_eq!(err.user_msg().key, "core.ops.busy");
    for running in [true, false] {
        r.shared.state.send_modify(|s| s.export.running = running);
        tokio::time::timeout(
            Duration::from_secs(10),
            state.wait_for(|s| s.diagnostics_export_running == running),
        )
        .await
        .expect("progress reached settings")
        .expect("state still published");
    }
}

/// The claim goes with the detached pack: a page that goes away mid-export (its future dropped)
/// does not free it, since nothing else marks the export busy before the pack registers.
#[tokio::test]
async fn the_export_claim_lives_as_long_as_the_detached_pack() {
    use crate::api_maintenance::export::{ExportClaim, in_background};

    let r = rig("export-detached");
    let claim = ExportClaim::take(r.shared.clone()).expect("the export claims it");
    let (finish, finished) = tokio::sync::oneshot::channel::<()>();
    let mut page = Box::pin(in_background(claim, async move {
        let _ = finished.await;
        Ok(())
    }));
    // The page polls once (the pack task starts), then goes away.
    let _ = tokio::time::timeout(Duration::ZERO, &mut page).await;
    drop(page);
    assert!(
        ExportClaim::take(r.shared.clone()).is_none(),
        "the running pack still holds the claim"
    );
    let _ = finish.send(());
    for _ in 0..200 {
        if ExportClaim::take(r.shared.clone()).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the claim outlived the pack");
}

/// Cancel works from the first moment of the pack, while the engines' `version` runs are still
/// gathered: the export ends Cancelled, writes nothing, and the page shows it idle again.
#[tokio::test]
async fn an_export_cancelled_while_gathering_writes_nothing() {
    let r = rig("export-cancel-early");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let dest = r._dir.0.join("diag.zip");
    let err = crate::api_maintenance::export::pack(r.shared.clone(), dest.clone(), cancel)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert!(!dest.exists(), "nothing written");
    assert!(!r.shared.state.borrow().export.running, "idle again");
}
