//! «Починить»: the auto-repair as one backend task (leaving the page never stops it between two
//! steps). Steps run in order, each independent of the others' outcome:
//! 1. our WFP filters removed outside a session (through the helper service, or in this
//!    elevated process; strict filters are kept),
//! 2. confirmed leftovers of the old version cleaned (elevated app only),
//! 3. engines of ours that no session owns stopped (own processes: no elevation needed),
//! 4. damaged or missing Smart RU lists restored if enabled, then read back.
//!
//! A step this process may not run is `blocked` with the reason, never reported as done.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vpnte_base::types::{KillSwitchLevel, Verdict};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_cleanup::legacy::{self, CleanupMarker, CleanupReport, Context, Mode, Run};
use vpnte_core::ops::{OpKind, OpStatus};
use vpnte_core::store::Store;
use vpnte_ui::maintenance::{
    DiagCategory, HealthSample, RepairEvidence, RepairStep, RepairView, StepOutcome, StepState,
    TunnelPhase,
};
use vpnte_winnet::process::SweepReport;
use vpnte_winnet::wfp::{
    Conn, FilterCleanup, KillSwitchState as WfpState, ProtectionError, RemoveReport,
};

use super::{
    Shared,
    observation::{Inputs, Observation},
    project, refused,
};
use crate::services::{Engines, KillSwitchStatus, TunnelOps};
use crate::support::detached;

/// Engines the sweep stops, in stop order (the TUN consumer first, then its upstreams).
pub(crate) const ENGINE_NAMES: [&str; 2] = ["sing-box.exe", "xray.exe"];

/// What the repair does to the machine. The app uses [`WindowsHost`]; tests use fakes, so no
/// test ever scans or stops a real process.
#[async_trait::async_trait]
pub(crate) trait RepairHost: Send + Sync + 'static {
    /// Full read-only observation, independent of the step receipts.
    async fn measure(&self, shared: &Shared) -> AppResult<HealthSample>;
    /// Inspect the old version's leftovers, if present repair and verify (blocking).
    fn legacy(&self, marker: &Store<CleanupMarker>, ctx: &Context) -> AppResult<Run>;
    /// Sweep and read back only these exact executable images (blocking).
    fn sweep(&self, images: &[PathBuf], names: &[&str]) -> AppResult<SweepReport>;
}

/// The real machine.
pub(crate) struct WindowsHost;

#[async_trait::async_trait]
impl RepairHost for WindowsHost {
    async fn measure(&self, shared: &Shared) -> AppResult<HealthSample> {
        let cancel = shared.backend.shutdown.child_token();
        let _stop = cancel.clone().drop_guard();
        let (report, protection) = tokio::try_join!(
            super::report::run(shared, cancel),
            super::protection::read(shared)
        )?;
        Ok(HealthSample { report, protection })
    }
    /// Refused while the old per-machine version is still installed: its boot-recovery task and
    /// firewall rules are its working parts then, not leftovers.
    fn legacy(&self, marker: &Store<CleanupMarker>, ctx: &Context) -> AppResult<Run> {
        if crate::setup::system::machine_wide_installed() {
            return Err(refused("app.maintenance.repair.legacyInstalled"));
        }
        legacy::run(marker, ctx, Mode::Repair)
    }

    fn sweep(&self, images: &[PathBuf], names: &[&str]) -> AppResult<SweepReport> {
        // The local process lease does not cover the helper. Its own engines
        // (including channel updates) live under its separate known folder.
        let service = vpnte_service::paths::install_dir().map_err(AppError::internal)?;
        if overlaps_service_tree(images, &service).map_err(AppError::internal)? {
            return Err(AppError::msg(
                ErrorKind::Validation,
                Msg::new("winnet.process.unsafeDir"),
            ));
        }
        let report = vpnte_engine::singbox_process::while_local_engines_idle(|| {
            vpnte_winnet::process::sweep_images(images, names)
        })
        .ok_or_else(|| refused("app.maintenance.repair.checkRunning"))?;
        Ok(report?)
    }
}

/// Check both ancestors and descendants on component boundaries. Engine paths
/// are canonical when present. The OS sweep separately validates every prefix.
fn overlaps_service(dir: &Path, service: &Path) -> bool {
    let (Some(dir), Some(service)) = (dir.to_str(), service.to_str()) else {
        return true;
    };
    // canonicalize() can supply a verbatim drive path, while the known
    // folder and canonical_exe() normally use ordinary drive paths.
    // Normalize only the comparison keys, not inputs to the OS sweep.
    let key = |p: &str| {
        PathBuf::from(
            p.strip_prefix(r"\\?\")
                .unwrap_or(p)
                .replace('\\', "/")
                .to_lowercase(),
        )
    };
    let dir = key(dir);
    let service = key(service);
    dir.starts_with(&service) || service.starts_with(&dir)
}

/// Reserve both the configured name and the real destination (e.g. a
/// junction). A missing helper is normal; other errors do not prove absence.
fn overlaps_service_tree(prefixes: &[PathBuf], service: &Path) -> std::io::Result<bool> {
    let overlaps = |path: &Path| prefixes.iter().any(|dir| overlaps_service(dir, path));
    if overlaps(service) {
        return Ok(true);
    }
    match std::fs::canonicalize(service) {
        Ok(real) => Ok(overlaps(&real)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Runs the repair in its own task and returns the view published last. Refused unless the
/// tunnel is idle, and while another repair runs.
pub(crate) async fn run(shared: Arc<Shared>) -> AppResult<RepairView> {
    detached(async move {
        idle(&shared)?;
        let started = shared.state.send_if_modified(|s| {
            if s.repair.running {
                return false;
            }
            s.protection = None;
            s.repair = RepairView {
                running: true,
                stopped: None,
                evidence: None,
                steps: RepairStep::ALL
                    .iter()
                    .map(|step| (*step, StepState::Pending))
                    .collect(),
            };
            true
        });
        if !started {
            return Err(refused("app.maintenance.repair.running"));
        }
        let mut run = RunLease {
            shared: &shared,
            finished: false,
        };
        let evidence = match checked_repair(&shared).await {
            Ok(evidence) => evidence,
            Err(err) => {
                run.stop(err.user_msg());
                return Err(err);
            }
        };
        let view = run.finish(evidence);
        shared.touch();
        Ok(view)
    })
    .await
}

/// Release the single-flight claim even on an unreadable baseline or panic.
/// Publish and take the receipt under the same lock so the next run cannot
/// replace it in between.
struct RunLease<'a> {
    shared: &'a Shared,
    finished: bool,
}

impl RunLease<'_> {
    fn stop(&mut self, reason: Msg) {
        self.shared.state.send_modify(|s| {
            s.repair = RepairView {
                stopped: Some(reason),
                ..RepairView::default()
            };
            self.finished = true;
        });
    }

    fn finish(&mut self, evidence: RepairEvidence) -> RepairView {
        let mut view = RepairView::default();
        self.shared.state.send_modify(|s| {
            s.protection = evidence
                .after
                .as_ref()
                .ok()
                .map(|after| after.protection.clone());
            s.repair.evidence = Some(Arc::new(evidence));
            s.repair.running = false;
            view = s.repair.clone();
            self.finished = true;
        });
        view
    }
}

impl Drop for RunLease<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.stop(Msg::new("ui.maintenance.repair.incomplete"));
        }
    }
}

async fn checked_repair(shared: &Arc<Shared>) -> AppResult<RepairEvidence> {
    let backend = &shared.backend;
    let tunnel = backend.tunnel()?;
    let observed = Observation::begin(tunnel.as_ref(), shared.epoch.current(), &backend.shutdown)?;
    let mut inputs = Inputs::begin(backend);
    let mut current = || {
        observed
            .current()
            .map_err(|_| refused("app.maintenance.inputsChanged"))?;
        inputs.current()?;
        idle(shared)
    };
    let started = vpnte_base::types::now_ms();
    let before = shared.host.measure(shared).await?;
    current()?;
    if !before.protection.idle
        || !before.report.identifiable()
        || !(started..=vpnte_base::types::now_ms()).contains(&before.report.ran_at)
    {
        return Err(refused("app.maintenance.repair.noBaseline"));
    }
    tracing::info!(
        checks = before.report.items.len(),
        "maintenance: auto-repair measured"
    );
    *shared.last_report.lock() = None;
    let mut check_legacy = false;
    for step in RepairStep::ALL {
        let outcome = match current() {
            Err(err) => StepOutcome::blocked(err.user_msg()),
            Ok(()) if step == RepairStep::Legacy && !backend.elevated => {
                // No journal replay over IPC. Both measurements already include
                // the helper's inspection; wait for the second before marking it.
                check_legacy = true;
                continue;
            }
            Ok(())
                if step == RepairStep::SmartRu && !backend.settings.read(|s| s.smart_ru_split) =>
            {
                let reason = Msg::new("app.maintenance.smartRu.off");
                tracing::info!(step = step.id(), reason = %reason.key, "maintenance: feature disabled");
                set_step(shared, step, StepState::Disabled(reason));
                continue;
            }
            Ok(()) => {
                set_step(shared, step, StepState::Running);
                run_step(shared, step).await
            }
        };
        log_step(step, &outcome);
        set_step(shared, step, StepState::Done(outcome));
    }
    if check_legacy {
        set_step(shared, RepairStep::Legacy, StepState::Running);
    }
    let after = async {
        current()?;
        let recheck = vpnte_base::types::now_ms();
        let after = shared.host.measure(shared).await?;
        current()?;
        if !after.protection.idle
            || before.protection.level != after.protection.level
            || !(recheck..=vpnte_base::types::now_ms()).contains(&after.report.ran_at)
            || after.report.ran_at <= before.report.ran_at
        {
            return Err(refused("app.maintenance.inputsChanged"));
        }
        Ok(after)
    }
    .await
    .map_err(|err| err.user_msg());
    if after.is_err() {
        *shared.last_report.lock() = None;
    }
    if check_legacy {
        let state = legacy_readback(&before, after.as_ref().ok());
        if let StepState::Done(outcome) = &state {
            log_step(RepairStep::Legacy, outcome);
        } else {
            tracing::info!("maintenance: legacy inventory unverified");
        }
        set_step(shared, RepairStep::Legacy, state);
    }
    Ok(RepairEvidence { before, after })
}

/// A clean result needs two observations of the same check. A warning on
/// the final read is actionable even when the first read was unavailable.
fn legacy_readback(before: &HealthSample, after: Option<&HealthSample>) -> StepState {
    fn row(sample: &HealthSample) -> Option<&vpnte_ui::maintenance::DiagItem> {
        sample.report.items.iter().find(|item| {
            item.category == DiagCategory::App && item.id == super::report::LEGACY_NETWORK
        })
    }
    let unknown = || StepState::Unverified(Msg::new(super::report::LEGACY_UNCHECKED));
    let Some(last) = after.filter(|s| s.report.identifiable()).and_then(row) else {
        return unknown();
    };
    let outcome = match last.verdict {
        Some(Verdict::Ok) if row(before).and_then(|r| r.verdict) == Some(Verdict::Ok) => {
            StepOutcome {
                message: Some(last.value.clone()),
                ..StepOutcome::done(Vec::new())
            }
        }
        Some(Verdict::Warn) => StepOutcome::blocked(last.value.clone()),
        Some(Verdict::Fail) => StepOutcome::failed(last.value.clone()),
        Some(Verdict::NotChecked) => return StepState::Unverified(last.value.clone()),
        Some(Verdict::Ok) | None => return unknown(),
    };
    StepState::Done(outcome)
}

/// Log each step once here, even when the user leaves the page. A skipped step still
/// needs an explanation in the UI, but it isn't a new fault in the app-log check.
fn step_level(outcome: &StepOutcome) -> tracing::Level {
    match (outcome.blocked, outcome.success, outcome.warning) {
        (true, _, _) => tracing::Level::INFO,
        (false, false, _) => tracing::Level::ERROR,
        (false, true, true) => tracing::Level::WARN,
        (false, true, false) => tracing::Level::INFO,
    }
}

fn log_step(step: RepairStep, outcome: &StepOutcome) {
    let step = step.id();
    let reason: Option<&str> = outcome.message.as_ref().map(|m| m.key.as_ref());
    match step_level(outcome) {
        tracing::Level::ERROR => tracing::error!(
            event_code = "maintenance.repair",
            step,
            reason,
            "maintenance: repair step failed"
        ),
        tracing::Level::WARN => {
            tracing::warn!(
                event_code = "maintenance.repair",
                step,
                reason,
                "maintenance: repair step needs attention"
            )
        }
        _ => tracing::info!(
            step,
            reason,
            blocked = outcome.blocked,
            "maintenance: repair step finished"
        ),
    }
}

/// The repair needs a tunnel without a session and without a transition.
fn idle(shared: &Shared) -> AppResult<()> {
    match project::live_phase(shared) {
        TunnelPhase::Off => {
            let tunnel = shared.backend.tunnel()?;
            let snapshot = tunnel.snapshot();
            let snapshot = snapshot.borrow();
            let status = tunnel.runtime_status();
            let status = status.borrow();
            if status.running
                || status.pid.is_some()
                || status.session.is_some()
                || snapshot.pid.is_some()
                || tunnel.kill_switch_view().borrow().pause.is_some()
            {
                return Err(refused("app.maintenance.repair.disconnectFirst"));
            }
            if snapshot.state != vpnte_tunnel::fsm::TunnelState::Disconnected {
                return Err(refused("app.maintenance.repair.unknownSession"));
            }
            Ok(())
        }
        TunnelPhase::Busy => Err(refused("app.maintenance.tunnelBusy")),
        TunnelPhase::On => Err(refused("app.maintenance.repair.disconnectFirst")),
    }
}

fn set_step(shared: &Shared, step: RepairStep, state: StepState) {
    shared.state.send_modify(|s| {
        if let Some((_, slot)) = s.repair.steps.iter_mut().find(|(id, _)| *id == step) {
            *slot = state;
        }
    });
}

async fn run_step(shared: &Arc<Shared>, step: RepairStep) -> StepOutcome {
    match step {
        RepairStep::Filters => filters(shared).await,
        RepairStep::Legacy => legacy_repair(shared).await,
        RepairStep::Engines => engines(shared).await,
        RepairStep::SmartRu => super::smart_ru::repair(shared).await,
    }
}

/// Step 1: remove only measured leftovers. No manual release from automatic repair.
async fn filters(shared: &Arc<Shared>) -> StepOutcome {
    match shared.backend.tunnel() {
        Ok(tunnel) => {
            let wfp = crate::api_helper::capability_now(&shared.backend)
                .kill_switch
                .works();
            filters_step(wfp, tunnel.as_ref()).await
        }
        Err(err) => StepOutcome::failed(err.user_msg()),
    }
}

/// `wfp`: our filters are reachable here (the helper service, or this elevated process).
pub(crate) async fn filters_step(wfp: bool, tunnel: &dyn TunnelOps) -> StepOutcome {
    if !wfp {
        return StepOutcome::blocked(Msg::new("app.maintenance.repair.viaService"));
    }
    let before = tunnel.kill_switch().await;
    let expected = before.settings.level;
    if expected == KillSwitchLevel::Strict
        || before
            .wfp
            .as_ref()
            .is_some_and(|w| w.level == KillSwitchLevel::Strict)
    {
        return StepOutcome::blocked(Msg::new("app.maintenance.repair.strictKept"));
    }
    let count = match idle_count(&before, expected) {
        None => return StepOutcome::blocked(ProtectionError::RepairRefused.msg()),
        Some(0) => return StepOutcome::done(Vec::new()),
        Some(count) => count,
    };
    let result = tunnel
        .cleanup_filters(FilterCleanup::RepairIdle { expected })
        .await;
    let after = tunnel.kill_switch().await;
    filters_outcome(count, result, idle_count(&after, expected))
}

fn idle_count(status: &KillSwitchStatus, expected: KillSwitchLevel) -> Option<u64> {
    let w = status.wfp.as_ref()?;
    if status.settings.level != expected
        || w.level != expected
        || w.conn != Conn::Disconnected
        || w.bfe_running != Some(true)
        || w.leak_protection_active
        || !matches!(
            (expected, w.kill_switch),
            (KillSwitchLevel::Off, WfpState::Off) | (KillSwitchLevel::Standard, WfpState::Armed)
        )
    {
        return None;
    }
    Some(u64::from(w.dynamic_filters?) + u64::from(w.persistent_filters?))
}

/// Compare the receipt against two separate reads. A manual reset receipt,
/// even with a clean final census, is never a successful idle cleanup.
pub(crate) fn filters_outcome(
    before: u64,
    result: AppResult<RemoveReport>,
    after: Option<u64>,
) -> StepOutcome {
    match result {
        Ok(r) if after != Some(0) || r.filters as u64 != before || r.sublayer || r.provider => {
            StepOutcome::failed(ProtectionError::CleanupUnverified.msg())
        }
        Ok(_) if before == 0 => StepOutcome::done(Vec::new()),
        Ok(r) => StepOutcome {
            message: Some(
                Msg::new("app.maintenance.repair.filtersRemoved").arg("count", r.filters),
            ),
            ..StepOutcome::done(Vec::new())
        },
        Err(err) => refusal_or_failure(&err),
    }
}

fn refusal_or_failure(err: &AppError) -> StepOutcome {
    match err.kind {
        ErrorKind::Permission | ErrorKind::Conflict => StepOutcome::blocked(err.user_msg()),
        _ => StepOutcome::failed(err.user_msg()),
    }
}

/// A job owns the lifecycle lane through its last readback, including when the
/// caller goes away. Never put network checks or downloads in this lane.
async fn while_idle<T: Send + 'static>(
    shared: &Arc<Shared>,
    work: impl FnOnce(&Shared) -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    let tunnel = shared.backend.tunnel()?;
    let context = shared.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tunnel
        .repair_idle(Box::new(move || {
            idle(&context)?;
            let result = work(&context)?;
            let _ = tx.send(result);
            Ok(())
        }))
        .await?;
    rx.await.map_err(AppError::internal)
}

/// Step 2: old version's leftovers. An attempt marker never justifies a blind reset.
async fn legacy_repair(shared: &Arc<Shared>) -> StepOutcome {
    let status = match shared.backend.tunnel() {
        Ok(tunnel) => tunnel.kill_switch().await,
        Err(err) => return StepOutcome::failed(err.user_msg()),
    };
    let Some(ctx) = cleanup_context(shared, &status) else {
        return StepOutcome::blocked(Msg::new("cleanup.legacy.unknown"));
    };
    legacy_outcome(
        while_idle(shared, move |shared| {
            if shared.backend.protection.read(|d| d.settings.level) != ctx.level
                || shared.backend.settings.read(|s| s.kill_switch) != ctx.level
            {
                return Err(refused("cleanup.legacy.unknown"));
            }
            shared.host.legacy(&shared.backend.cleanup, &ctx)
        })
        .await,
    )
}

/// `strict_ready`: the persistent strict set is in place, so the old blocks may go (spec
/// firewall-recovery §6.6 step 0); for the other levels it does not matter.
fn cleanup_context(shared: &Shared, status: &KillSwitchStatus) -> Option<Context> {
    let level = status.settings.level;
    let w = status.wfp.as_ref()?;
    if w.level != level
        || w.bfe_running != Some(true)
        || w.conn != Conn::Disconnected
        || w.dynamic_filters != Some(0)
        || w.kill_switch == WfpState::Failed
    {
        return None;
    }
    let strict_ready = level == KillSwitchLevel::Strict
        && w.kill_switch == WfpState::Blocking
        && w.persistent_filters? > 0;
    if !strict_ready && idle_count(status, level) != Some(0) {
        return None;
    }
    Some(Context {
        resources: shared.backend.dirs.resources.clone(),
        level,
        strict_ready,
    })
}

pub(crate) fn legacy_outcome(result: AppResult<Run>) -> StepOutcome {
    match result {
        Ok(Run::Finished(report)) => cleanup_outcome(&report),
        Ok(Run::NotDue) => StepOutcome::done(Vec::new()),
        Ok(Run::Deferred) => {
            StepOutcome::blocked(Msg::new("app.maintenance.repair.legacyDeferred"))
        }
        Err(err) => refusal_or_failure(&err),
    }
}

fn cleanup_outcome(report: &CleanupReport) -> StepOutcome {
    let changed = report.steps.iter().filter(|r| r.changed).count();
    let failed = report
        .steps
        .iter()
        .filter(|r| r.outcome == legacy::Outcome::Failed)
        .count();
    let summary = Msg::new("cleanup.legacy.notice.summary")
        .arg("changed", changed)
        .arg("failed", failed);
    if report.failed() {
        StepOutcome::failed(summary)
    } else if let Some(skipped) = report
        .steps
        .iter()
        .find(|r| r.outcome == legacy::Outcome::Skipped)
    {
        StepOutcome::blocked(skipped.msg())
    } else if report.steps.is_empty() {
        StepOutcome::failed(Msg::new("cleanup.legacy.unconfirmed"))
    } else if changed == 0 {
        StepOutcome::done(Vec::new())
    } else {
        StepOutcome {
            message: Some(summary),
            // The old firewall was reset: worth a look even though nothing failed.
            warning: report.firewall_reset || report.firewall_allow_all,
            ..StepOutcome::done(Vec::new())
        }
    }
}

/// Step 3: engines under the folders our engines run from that no session owns. Refused while
/// a server check runs its own probe engines (they live there too); the repair already
/// requires a tunnel without a session, so no session engine is running.
pub(super) async fn engines(shared: &Arc<Shared>) -> StepOutcome {
    let result = while_idle(shared, sweep_idle).await;
    match result {
        Err(err) if err.kind == ErrorKind::Conflict => StepOutcome::blocked(err.user_msg()),
        result => engines_outcome(result),
    }
}

/// Re-check after admission, on the blocking thread. Keep the lane until the
/// whole sweep has drained, not just until the caller leaves the page.
fn sweep_idle(shared: &Shared) -> AppResult<SweepReport> {
    if probes_running(shared) {
        return Err(refused("app.maintenance.repair.checkRunning"));
    }
    let images = engine_images(&shared.backend.engines, &shared.backend.live_engines());
    shared.host.sweep(&images, &ENGINE_NAMES)
}

/// Both sides of an engine update. A directory plus a set of names would
/// also authorize unrelated copies in subfolders or beside the other engine.
pub(crate) fn engine_images(bundled: &Engines, live: &Engines) -> Vec<PathBuf> {
    let mut images = vec![
        bundled.singbox.clone(),
        live.singbox.clone(),
        bundled.xray.clone(),
        live.xray.clone(),
    ];
    images.dedup();
    images
}

/// A key health check of the servers page runs temporary probe engines.
pub(super) fn probes_running(shared: &Shared) -> bool {
    shared
        .backend
        .ops
        .list()
        .iter()
        .any(|op| op.status == OpStatus::Running && op.kind == OpKind::HealthCheck)
}

/// Survivors fail the step; candidates of unknown ownership are a warning (never "clean").
pub(crate) fn engines_outcome(result: AppResult<SweepReport>) -> StepOutcome {
    let report = match result {
        Ok(report) => report,
        Err(err) => return StepOutcome::failed(err.user_msg()),
    };
    let Some(summary) = report.summary() else {
        return StepOutcome::done(Vec::new());
    };
    if !report.survived.is_empty() {
        return StepOutcome::failed(summary);
    }
    StepOutcome {
        message: Some(summary),
        warning: !report.unknown.is_empty(),
        ..StepOutcome::done(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_skips_are_not_new_faults_but_uncertainty_and_failure_still_count() {
        let reason = Msg::new("test.reason");
        let done = StepOutcome::done(Vec::new());
        assert_eq!(step_level(&done), tracing::Level::INFO);
        assert_eq!(
            step_level(&StepOutcome::blocked(reason.clone())),
            tracing::Level::INFO
        );
        assert_eq!(
            step_level(&StepOutcome {
                warning: true,
                ..done
            }),
            tracing::Level::WARN
        );
        assert_eq!(
            step_level(&StepOutcome::failed(reason)),
            tracing::Level::ERROR
        );
    }

    #[test]
    fn ordinary_and_verbatim_paths_share_the_same_service_tree() {
        let service = Path::new(r"C:\Program Files\VPN Tunnel Enforcer Service");
        let canonical = Path::new(r"\\?\c:\Program Files\VPN Tunnel Enforcer Service");
        let engines = Path::new(r"\\?\C:\Program Files\VPN Tunnel Enforcer Service\engines");
        assert!(overlaps_service(canonical, service));
        assert!(overlaps_service(engines, service));
        assert!(overlaps_service(Path::new(r"C:\Program Files"), canonical));
        assert!(!overlaps_service(
            Path::new(r"\\?\C:\Program Files\VPN Tunnel Enforcer Service2"),
            service,
        ));
        assert!(!overlaps_service(
            Path::new(r"D:\Program Files\VPN Tunnel Enforcer Service"),
            canonical,
        ));
    }

    #[test]
    fn application_repair_never_shares_the_service_tree() {
        let base = Path::new("Program Files");
        let service = base.join("VPN Tunnel Enforcer Service");
        assert!(overlaps_service(base, &service));
        assert!(overlaps_service(&service, &service));
        assert!(overlaps_service(
            &base.join("VPN TUNNEL ENFORCER SERVICE").join("engines"),
            &service
        ));
        assert!(!overlaps_service(
            &base.join("VPN Tunnel Enforcer"),
            &service
        ));
        assert!(!overlaps_service(
            &base.join("VPN Tunnel Enforcer Service2"),
            &service
        ));
    }
}
