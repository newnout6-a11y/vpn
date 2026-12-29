//! One-shot cleanup of what the old Electron app may have left in the system (firewall-recovery
//! spec §6.6 / §6.7): its Windows Firewall rules and profile defaults, sing-box's `sing-tun`
//! inbound rules, the old WFP IPv6 sublayer, the boot-recovery tasks, adapter IPv6 / DNS
//! leftovers recorded in its journals, orphaned engines and staged files under
//! `%ProgramData%\VPNTE`. Every step is independent and reports into one [`CleanupReport`]; the
//! per-user marker [`CleanupMarker`] records completion and retries.
//!
//! Everything here is blocking (COM, BFE, INetCfg, process waits): call it from
//! `tokio::task::spawn_blocking`. Acting needs elevation; unelevated calls return
//! `ErrorKind::Permission` before touching anything.

mod adapters;
mod com;
mod files;
mod firewall;
mod inspection;
mod journal;
mod marker;
mod netcfg;
mod policy;
mod procs;
mod report;
mod tasks;
mod trust;
mod wfp;

use std::path::{Path, PathBuf};

use vpnte_base::types::{KillSwitchLevel, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::store::Store;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

pub use marker::{CleanupMarker, MAX_ATTEMPTS};
pub use report::{CleanupReport, Outcome, StepId, StepRecord};

use inspection::Evidence;
use journal::Journals;

/// Inputs of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// Resources dir of the running install (`DataDirs::resources`); its `sing-box.exe` names
    /// the `sing-tun` firewall rule that uninstall deletes.
    pub resources: PathBuf,
    /// The kill-switch level after the settings import.
    pub level: KillSwitchLevel,
    /// `Protection::startup()` succeeded. With `Strict` the old firewall / WFP blocks are only
    /// removed once the persistent WFP set is in place, so removing them never opens a gap
    /// (spec §6.6 step 0); otherwise those two steps fail and are retried.
    pub strict_ready: bool,
}

/// Which trigger runs the cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The elevated start-up: honours the marker (completed, or 3 failed attempts).
    Startup,
    /// Interactive maintenance: only replay proven leftovers, then re-read.
    Repair,
}

/// What [`run`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// Completed earlier, or retries exhausted (see [`CleanupMarker::gave_up`]).
    NotDue,
    /// An old Electron instance is running, or could not be ruled out (process list or a
    /// candidate's image unreadable): nothing was done and no attempt was counted.
    Deferred,
    /// The steps ran; the marker holds their records.
    Finished(CleanupReport),
}

fn needs_admin() -> AppError {
    AppError::msg(ErrorKind::Permission, Msg::new("cleanup.legacy.needsAdmin"))
}

fn lock() -> AppResult<std::sync::MutexGuard<'static, ()>> {
    static RUNNING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    RUNNING
        .try_lock()
        .map_err(|_| AppError::conflict(Msg::new("cleanup.legacy.busy")))
}

/// Same read-only inventory as the repair. No marker updates, no changes to
/// Windows policy. The absence of a marker says nothing about this machine.
pub fn has_leftovers() -> AppResult<bool> {
    if !vpnte_winnet::elevation::is_elevated() {
        return Err(needs_admin());
    }
    let _lease = lock()?;
    if procs::old_app_running() {
        return Err(AppError::conflict(Msg::new("cleanup.legacy.busy")));
    }
    Evidence::read(&vpnte_root()?)
        .map(|plan| !plan.empty())
        .ok_or_else(|| AppError::conflict(Msg::new("cleanup.legacy.unknown")))
}

/// The one-shot cleanup at start-up (after the settings import and, for `Strict`, after
/// `Protection::startup()`), or again from the maintenance page. The attempt is recorded in
/// the marker before anything is changed, so a crash mid-run still counts.
pub fn run(marker: &Store<CleanupMarker>, ctx: &Context, mode: Mode) -> AppResult<Run> {
    if !vpnte_winnet::elevation::is_elevated() {
        return Err(needs_admin());
    }
    let _lease = lock()?;
    if mode == Mode::Startup && !marker.read(CleanupMarker::is_due) {
        return Ok(Run::NotDue);
    }
    if procs::old_app_running() {
        tracing::info!("legacy cleanup deferred: the old app is running");
        return Ok(Run::Deferred);
    }
    let root = vpnte_root()?;
    let plan = if mode == Mode::Repair {
        let plan = Evidence::read(&root)
            .ok_or_else(|| AppError::conflict(Msg::new("cleanup.legacy.unknown")))?;
        if plan.empty() {
            return Ok(Run::NotDue);
        }
        if ctx.level == KillSwitchLevel::Strict && !ctx.strict_ready {
            return Err(AppError::conflict(Msg::new("cleanup.legacy.unknown")));
        }
        Some(plan)
    } else {
        None
    };
    marker.update(|m| m.begin(now_ms()))?;
    let report = cleanup_steps(&root, ctx, plan.as_ref());
    let verified = mode == Mode::Startup || repair_verified(&report, Evidence::read(&root));
    marker.update(|m| m.finish(&report, now_ms(), verified))?;
    if mode == Mode::Repair
        && (!marker.matches_disk(&marker.snapshot())
            || (!verified
                && report
                    .steps
                    .iter()
                    .all(|step| step.outcome == Outcome::Done)))
    {
        return Err(AppError::msg(
            ErrorKind::Internal,
            Msg::new("cleanup.legacy.unconfirmed"),
        ));
    }
    Ok(Run::Finished(report))
}

fn repair_verified(report: &CleanupReport, after: Option<Evidence>) -> bool {
    !report.steps.is_empty()
        && report
            .steps
            .iter()
            .all(|step| step.outcome == Outcome::Done)
        && after.is_some_and(|evidence| evidence.empty())
}

/// `--cleanup` / uninstall (spec §6.7): old engine orphans (so their staged folders can go),
/// journals, Windows Firewall, `sing-tun` rules of this install and the old copies, legacy
/// WFP, boot tasks and files. Our own WFP provider (`wfp::remove_all`) and the proxy baseline
/// are the app's. Exit code: [`CleanupReport::exit_code`].
pub fn uninstall(ctx: &Context) -> AppResult<CleanupReport> {
    if !vpnte_winnet::elevation::is_elevated() {
        return Err(needs_admin());
    }
    let root = vpnte_root()?;
    let runtime = root.join("runtime");
    let mut report = CleanupReport::default();
    report.push(procs::stop_orphans(&runtime));
    let journals = Journals::read(&root, &trust::check);
    report.push(journals.record());
    let firewall = firewall::clean_kill_switch(&journals, &mut report, None);
    report.push(firewall);
    report.push(wfp::clean());
    let engines = [ctx.resources.join(firewall::ENGINE_EXE)];
    report.push(firewall::clean_singtun(&engines, &runtime, None));
    report.push(tasks::clean());
    let finished = finished_journals(&journals, &report, false, false);
    report.push(files::clean(&root, &finished, &trust::check));
    Ok(report)
}

/// `%ProgramData%\VPNTE` from the known folder (not the environment variable, which any
/// process can set for us).
fn vpnte_root() -> AppResult<PathBuf> {
    // SAFETY: no token; the returned string is freed with CoTaskMemFree below.
    let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .map_err(AppError::internal)?;
    // SAFETY: a NUL-terminated string allocated by the call.
    let path = unsafe { raw.to_string() };
    // SAFETY: allocated with CoTaskMemAlloc by SHGetKnownFolderPath, freed once.
    unsafe { CoTaskMemFree(Some(raw.0 as *const _)) };
    Ok(PathBuf::from(path.map_err(AppError::internal)?).join("VPNTE"))
}

/// Spec §6.6 steps 1-10 in order; each step is independent and only adds its record.
fn cleanup_steps(root: &Path, ctx: &Context, plan: Option<&Evidence>) -> CleanupReport {
    let runtime = root.join("runtime");
    let mut report = CleanupReport::default();
    let journals = Journals::read(root, &trust::check);
    if let Some(plan) = plan
        && (!plan.matches(&journals)
            || procs::old_app_running()
            || Evidence::read(root).as_ref() != Some(plan))
    {
        report.push(StepRecord::new(
            StepId::Journals,
            Outcome::Failed,
            "legacy inventory changed during inspection",
        ));
        return report;
    }
    if plan.is_none_or(|p| p.processes) {
        report.push(procs::stop_orphans(&runtime));
    }
    report.push(journals.record());
    if ctx.level == KillSwitchLevel::Strict && !ctx.strict_ready {
        let detail = "strict protection is not in place yet: the old blocks are kept";
        report.push(StepRecord::new(StepId::Firewall, Outcome::Failed, detail));
        report.push(StepRecord::new(StepId::LegacyWfp, Outcome::Failed, detail));
    } else {
        if plan.is_none_or(|p| p.firewall) {
            let firewall =
                firewall::clean_kill_switch(&journals, &mut report, plan.map(|p| &p.inventory));
            report.push(firewall);
        }
        if plan.is_none_or(|p| p.wfp) {
            report.push(wfp::clean());
        } else if plan.is_some_and(|p| p.firewall) {
            report.push(if wfp::pending() == Some(false) {
                StepRecord::new(StepId::LegacyWfp, Outcome::Done, "no legacy sublayer")
            } else {
                StepRecord::new(
                    StepId::LegacyWfp,
                    Outcome::Failed,
                    "sublayer changed during inspection",
                )
            });
        }
    }
    // The running install's own rule stays (sing-box re-adds it on every TUN start anyway);
    // uninstall removes it.
    if plan.is_none_or(|p| !p.inventory.singtun.is_empty()) {
        report.push(firewall::clean_singtun(
            &[],
            &runtime,
            plan.map(|p| p.inventory.singtun.as_slice()),
        ));
    }
    // In particular a leftover file or a boot task must not trigger the
    // first-install DNS heuristic on unrelated physical interfaces.
    let mut adapters_done = false;
    if plan.is_none_or(|p| p.adapters && journals.adapters.valid().is_some()) {
        let adapters = adapters::restore(&journals);
        adapters_done = adapters.journal_done;
        report.push(adapters.record);
        report.push(policy::restore(&journals, &policy::Hklm));
    }
    let mut tun_done = false;
    if plan.is_none_or(|p| p.tun) {
        let tun = adapters::tun_leftover(&journals);
        tun_done = tun.journal_done;
        report.push(tun.record);
    }
    if plan.is_none_or(|p| p.tasks) {
        report.push(tasks::clean());
    }
    if plan.is_none_or(|p| p.files) {
        if let Some(plan) = plan
            && (!plan.matches(&Journals::read(root, &trust::check))
                || report.steps.iter().any(|r| r.outcome != Outcome::Done))
        {
            report.push(StepRecord::new(
                StepId::Files,
                Outcome::Failed,
                "incomplete replay; old files kept",
            ));
            return report;
        }
        let finished = finished_journals(&journals, &report, adapters_done, tun_done);
        report.push(files::clean(root, &finished, &trust::check));
    }
    report
}

/// Journals that were used and whose replay finished in this run: only those are deleted (the
/// journals are machine-wide, a skipped or failed replay stays for a later run or user).
fn finished_journals(
    journals: &Journals,
    report: &CleanupReport,
    adapters_done: bool,
    tun_done: bool,
) -> Vec<&'static str> {
    let done = |step| report.outcome(step) == Some(Outcome::Done);
    let firewall = done(StepId::Firewall);
    let wfp_ok = matches!(
        report.outcome(StepId::LegacyWfp),
        Some(Outcome::Done | Outcome::Skipped)
    );
    // A salvaged journal whose saved values were used stays, like the adapter journal.
    let firewall_complete = journals
        .firewall
        .valid()
        .is_some_and(|f| f.skipped.is_empty() || journals.strict_evidence());
    let candidates = [
        (journal::FIREWALL, firewall_complete && firewall && wfp_ok),
        (
            journal::POLICY,
            journals.policy.valid().is_some() && firewall,
        ),
        (
            journal::ADAPTERS,
            journals.adapters.valid().is_some() && adapters_done && done(StepId::DnsPolicy),
        ),
        (
            journal::TUN_OWNER,
            journals.tun_owner.valid().is_some() && tun_done,
        ),
    ];
    candidates
        .into_iter()
        .filter_map(|(name, finished)| finished.then_some(name))
        .collect()
}

#[cfg(test)]
mod tests;
