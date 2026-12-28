//! «Починить»: the auto-repair as one backend task (leaving the page never stops it between two
//! steps). Steps run in order, each independent of the others' outcome:
//! 1. our WFP filters removed outside a session (through the helper service, or in this
//!    elevated process; strict filters are kept),
//! 2. the old version's network cleanup run again (elevated app only, not via the helper),
//! 3. engines of ours that no session owns stopped (own processes: no elevation needed).
//!
//! A step this process may not run is `blocked` with the reason, never reported as done.
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_cleanup::legacy::{self, CleanupMarker, CleanupReport, Context, Mode, Run};
use vpnte_core::ops::{OpKind, OpStatus};
use vpnte_core::store::Store;
use vpnte_ui::maintenance::{RepairStep, RepairView, StepOutcome, StepState, TunnelPhase};
use vpnte_winnet::process::SweepReport;
use vpnte_winnet::wfp::{KillSwitchState as WfpState, RemoveReport};

use super::{Shared, project, refused};
use crate::services::{Engines, KillSwitchStatus, TunnelOps};
use crate::support::{blocking, detached};

/// Engines the sweep stops, in stop order (the TUN consumer first, then its upstreams).
pub(crate) const ENGINE_NAMES: [&str; 2] = ["sing-box.exe", "xray.exe"];

/// What the repair does to the machine. The app uses [`WindowsHost`]; tests use fakes, so no
/// test ever scans or stops a real process.
pub(crate) trait RepairHost: Send + Sync + 'static {
    /// `vpnte_cleanup::legacy::run` in "run again" mode (blocking).
    fn legacy(&self, marker: &Store<CleanupMarker>, ctx: &Context) -> AppResult<Run>;
    /// `vpnte_winnet::process::sweep_orphans` over `prefixes` (blocking, ≤ 3 s per name).
    fn sweep(&self, prefixes: &[PathBuf], names: &[&str]) -> AppResult<SweepReport>;
}

/// The real machine.
pub(crate) struct WindowsHost;

impl RepairHost for WindowsHost {
    /// Refused while the old per-machine version is still installed: its boot-recovery task and
    /// firewall rules are its working parts then, not leftovers.
    fn legacy(&self, marker: &Store<CleanupMarker>, ctx: &Context) -> AppResult<Run> {
        if crate::setup::system::machine_wide_installed() {
            return Err(refused("app.maintenance.repair.legacyInstalled"));
        }
        legacy::run(marker, ctx, Mode::Again)
    }

    fn sweep(&self, prefixes: &[PathBuf], names: &[&str]) -> AppResult<SweepReport> {
        // The local process lease does not cover the helper. Its own engines
        // (including channel updates) live under its separate known folder.
        let service = vpnte_service::paths::install_dir().map_err(AppError::internal)?;
        if overlaps_service_tree(prefixes, &service).map_err(AppError::internal)? {
            return Err(AppError::msg(
                ErrorKind::Validation,
                Msg::new("winnet.process.unsafeDir"),
            ));
        }
        let report = vpnte_engine::singbox_process::while_local_engines_idle(|| {
            vpnte_winnet::process::sweep_orphans(prefixes, names)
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
            s.repair = RepairView {
                running: true,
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
        tracing::info!("maintenance: auto-repair started");
        for step in RepairStep::ALL {
            set_step(&shared, step, StepState::Running);
            let outcome = match idle(&shared) {
                // A session started meanwhile: the remaining steps are refused, not failed.
                Err(err) => StepOutcome::blocked(err.user_msg()),
                Ok(()) => run_step(&shared, step).await,
            };
            log_step(step, &outcome);
            set_step(&shared, step, StepState::Done(outcome));
        }
        shared.state.send_modify(|s| s.repair.running = false);
        shared.touch();
        Ok(shared.state.borrow().repair.clone())
    })
    .await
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
        tracing::Level::ERROR => tracing::error!(step, reason, "maintenance: repair step failed"),
        tracing::Level::WARN => {
            tracing::warn!(step, reason, "maintenance: repair step needs attention")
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
        TunnelPhase::Off => Ok(()),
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
        RepairStep::Legacy => legacy_again(shared).await,
        RepairStep::Engines => engines(shared).await,
    }
}

/// Step 1: our filters. Strict keeps its persistent filters (the reset would also switch the
/// level to off: a downgrade nobody asked for); the release itself holds the tunnel's lane.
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
    let level = tunnel.kill_switch().await.settings.level;
    if level.effective(tunnel.always_available()) == KillSwitchLevel::Strict {
        return StepOutcome::blocked(Msg::new("app.maintenance.repair.strictKept"));
    }
    filters_outcome(tunnel.release_kill_switch().await)
}

/// A refusal (no WFP here, a session meanwhile) is `blocked`; any other error `failed`.
pub(crate) fn filters_outcome(result: AppResult<RemoveReport>) -> StepOutcome {
    match result {
        Ok(r) if r.filters == 0 && !r.sublayer && !r.provider => StepOutcome::done(Vec::new()),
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

/// Step 2: the old version's leftovers, removed again ("run again" ignores the marker).
async fn legacy_again(shared: &Arc<Shared>) -> StepOutcome {
    if !shared.backend.elevated {
        return StepOutcome::blocked(Msg::new("ui.maintenance.steps.legacyNeedsAdmin"));
    }
    let ctx = match shared.backend.tunnel() {
        Ok(tunnel) => {
            let always = tunnel.always_available();
            cleanup_context(shared, &tunnel.kill_switch().await, always)
        }
        Err(err) => return StepOutcome::failed(err.user_msg()),
    };
    let (host, marker) = (shared.host.clone(), shared.backend.cleanup.clone());
    legacy_outcome(blocking(move || host.legacy(&marker, &ctx)).await)
}

/// `strict_ready`: the persistent strict set is in place, so the old blocks may go (spec
/// firewall-recovery §6.6 step 0); for the other levels it does not matter.
/// `always`: "Always" is in force here; otherwise a stored `strict` counts as `standard`.
fn cleanup_context(shared: &Shared, status: &KillSwitchStatus, always: bool) -> Context {
    let level = status.settings.level.effective(always);
    let strict_ready = status.wfp.as_ref().is_some_and(|w| {
        w.kill_switch != WfpState::Failed && w.persistent_filters.unwrap_or(0) > 0
    });
    Context {
        resources: shared.backend.dirs.resources.clone(),
        level,
        strict_ready: level != KillSwitchLevel::Strict || strict_ready,
    }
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
    let Ok(tunnel) = shared.backend.tunnel() else {
        return StepOutcome::blocked(Msg::new("app.maintenance.tunnelBusy"));
    };
    let context = shared.clone();
    let result = tunnel
        .repair_engines(Box::new(move || sweep_idle(&context)))
        .await;
    match result {
        Err(err) if err.kind == ErrorKind::Conflict => StepOutcome::blocked(err.user_msg()),
        result => engines_outcome(result),
    }
}

/// Re-check after admission, on the blocking thread. Keep the lane until the
/// whole sweep has drained, not just until the caller leaves the page.
fn sweep_idle(shared: &Shared) -> AppResult<SweepReport> {
    idle(shared)?;
    let tunnel = shared.backend.tunnel()?;
    let busy = {
        let status = tunnel.runtime_status();
        let status = status.borrow();
        status.running || status.pid.is_some() || status.session.is_some()
    };
    if busy || tunnel.kill_switch_view().borrow().pause.is_some() {
        return Err(refused("app.maintenance.repair.disconnectFirst"));
    }
    if probes_running(shared) {
        return Err(refused("app.maintenance.repair.checkRunning"));
    }
    // The app start's folders and the live ones: after an engine update either may hold one.
    let mut dirs = engine_dirs(&shared.backend.engines);
    dirs.extend(engine_dirs(&shared.backend.live_engines()));
    dirs.sort();
    dirs.dedup();
    shared.host.sweep(&dirs, &ENGINE_NAMES)
}

/// The folders of the bundled engines, spelled as they are launched (canonical when present):
/// the sweep matches image paths, and another spelling of the same folder would match nothing.
pub(crate) fn engine_dirs(engines: &Engines) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [&engines.singbox, &engines.xray]
        .into_iter()
        .filter_map(|exe| exe.parent().map(Path::to_path_buf))
        .collect();
    dirs.dedup();
    dirs
}

/// A key health check of the servers page runs temporary probe engines.
fn probes_running(shared: &Shared) -> bool {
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
