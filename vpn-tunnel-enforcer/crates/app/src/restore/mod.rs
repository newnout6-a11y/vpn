//! The logon restore of a proxy-mode session (RU-2026 re-check item 14c). The crash guardian
//! ([`crate::crash_watch`]) covers a crash of the running app, not a logoff or a power loss:
//! then the per-user system proxy, the opted-in variables and dev tools stay pointed at a dead
//! loopback port until the app starts again, and with autostart off nothing starts it. So,
//! while the tweak journal holds a Soft session:
//! - a [`LogonValue`] (`HKCU\…\RunOnce`) runs `"<exe>" --restore-proxy` at the next sign-in;
//!   that process ([`run`]) rolls back what the journal's last writer left once that process is
//!   gone, with the crash guardian's code (journal lock, idempotent: a newer session is never
//!   undone), and exits before any UI;
//! - a hidden window rolls back at `WM_ENDSESSION` while the app still runs ([`at_start`]).
//!
//! The value goes on every complete rollback (Windows deletes it itself before it starts the
//! restore) and at a normal start only if no Soft obligation remains. An overridden data dir leaves
//! it alone ([`LogonValue::current`]).
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vpnte_automation::hardening;
use vpnte_automation::tweaks::journal::CheckedJournal;
use vpnte_automation::tweaks::soft::SOFT_FEATURES;
use vpnte_automation::tweaks::{RollbackReport, SoftSystem};
use vpnte_core::paths::DataDirs;

use crate::crash_watch::EXIT_INCOMPLETE;

mod logon;
mod session_end;
#[cfg(test)]
mod tests;

pub use logon::{LogonValue, VALUE};

/// The argument of the logon restore process.
pub const FLAG: &str = "--restore-proxy";

/// The `--restore-proxy` process. Writes no log: the app started at the same sign-in rotates
/// it and must not find a second writer in it. Leaves the `RunOnce` key alone: Windows deleted
/// the value before starting it, and a program started from that key must not write to it
/// while Windows works through it (it may start the new value at once: a loop on a value that
/// keeps failing). What a failed rollback leaves waits for the next start's recovery.
pub fn run() -> ExitCode {
    let Ok(dirs) = DataDirs::resolve() else {
        return ExitCode::from(EXIT_INCOMPLETE);
    };
    match roll_back_orphaned(&dirs.root, SoftSystem::current_user()) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(report)) if report.is_complete() => ExitCode::SUCCESS,
        _ => ExitCode::from(EXIT_INCOMPLETE),
    }
}

/// An ordinary start is not proof of recovery. Until the startup rollback
/// has committed the previous session's obligations, leave its retry in place.
/// Avoid a normal Store open here: malformed input must remain unchanged.
fn retire_idle(root: &Path, value: &LogonValue) -> io::Result<bool> {
    let checked = CheckedJournal::open(root, hardening::admit)?;
    if checked.as_ref().is_some_and(|j| j.holds(&SOFT_FEATURES)) {
        return Ok(false);
    }
    // Retire while still holding the checked journal lock. If no file exists
    // the caller already owns the profile and has not started any session.
    let cleared = value.clear()?;
    drop(checked);
    Ok(cleared)
}

/// Primary instance, before recovery: keep a pending retry and start this
/// process's end-session handler.
pub fn at_start(root: PathBuf) {
    if let Some(value) = LogonValue::current()
        && let Err(e) = retire_idle(&root, &value)
    {
        tracing::warn!(error = %e, "startup: logon retry not retired");
    }
    let started = session_end::start(move || {
        // Everything is ending: nobody needs the environment broadcast, and Explorer reads the
        // variables again at the next sign-in.
        let sys = SoftSystem {
            broadcast: false,
            ..SoftSystem::current_user()
        };
        match roll_back_at_end(&root, sys, LogonValue::current().as_ref()) {
            Ok(report) => tracing::info!(
                restored = report.restored.len(),
                failed = report.failed.len(),
                "session end: soft rollback"
            ),
            Err(error) => {
                tracing::warn!(%error, "session end: rollback unverified, keeping logon restore")
            }
        }
    });
    if let Err(e) = started {
        tracing::warn!(error = %e, "session-end rollback not armed");
    }
}

/// Registers this process's logon value, with the crash watcher before the first write of a
/// proxy session. Blocking (one registry write); a failure is only logged.
pub fn arm() {
    if let Some(value) = LogonValue::current()
        && let Err(e) = value.set()
    {
        tracing::warn!(error = %e, "logon restore value not set");
    }
}

/// Removes the logon value once nothing of the session is journalled any more. Blocking.
pub fn disarm() {
    if let Some(value) = LogonValue::current()
        && let Err(e) = value.clear()
    {
        tracing::warn!(error = %e, "logon restore value not removed");
    }
}

/// Nothing to do only when a live process owns the session or no Soft
/// obligations exist. Unknown ownership, invalid data and lock failures are
/// incomplete. The maintenance path never silently quarantines the evidence.
pub(super) fn roll_back_orphaned(
    root: &Path,
    sys: SoftSystem,
) -> io::Result<Option<RollbackReport>> {
    let Some(journal) = CheckedJournal::open(root, hardening::admit)? else {
        return Ok(None);
    };
    if !journal.holds(&SOFT_FEATURES) {
        return Ok(None);
    }
    let writer = journal.writer().ok_or(io::ErrorKind::InvalidData)?;
    if writer.try_is_running()? {
        return Ok(None);
    }
    journal.rollback(&sys, &SOFT_FEATURES).map(Some)
}

/// At session end, leave an existing logon retry intact on an uncertain
/// read/commit. Follow a verified rollback under the very same journal lock.
pub(super) fn roll_back_at_end(
    root: &Path,
    sys: SoftSystem,
    logon: Option<&LogonValue>,
) -> io::Result<RollbackReport> {
    let Some(journal) = CheckedJournal::open(root, hardening::admit)? else {
        return Ok(RollbackReport::default());
    };
    if !journal.holds(&SOFT_FEATURES) {
        return Ok(RollbackReport::default());
    }
    let report = journal.rollback(&sys, &SOFT_FEATURES)?;
    if let Some(value) = logon {
        value.follow(&report);
    }
    Ok(report)
}
