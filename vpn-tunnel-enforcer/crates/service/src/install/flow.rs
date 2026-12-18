//! The order of install / uninstall and what follows a failed step, over [`Machine`] (real:
//! `install::System` and `scm::manage::Removal`; tests: a recording fake). Reviews 4555679947 (an install that fails after
//! stopping the old service starts it again) and 4555679938 (an uninstall whose WFP clean-up
//! failed keeps the service, so strict filters left behind can still be removed).
use std::path::PathBuf;

use vpnte_base::{AppError, AppResult, ErrorKind, Msg};

/// `uninstall` / the last user's removal could not remove our WFP filters: the service stays
/// (registration, files, original start type) so a retry or its own start-up can remove them.
pub const FILTERS_KEPT: &str = "service.uninstall.filtersKept";
/// `install` failed after stopping the old service and could not start it again.
pub const NOT_RESTARTED: &str = "service.install.notRestarted";
/// `uninstall` removed the service, but files another program keeps open stay in its folder
/// (arg `folder`).
pub const FILES_LEFT: &str = "service.uninstall.filesLeft";
/// The verbs' exit codes of [`FILTERS_KEPT`], [`NOT_RESTARTED`] and [`FILES_LEFT`].
pub const EXIT_FILTERS_KEPT: u8 = 3;
pub const EXIT_NOT_RESTARTED: u8 = 4;
pub const EXIT_FILES_LEFT: u8 = 6;

/// The machine effects of install, each one step.
pub(crate) trait Machine {
    /// Start type: `false` = disabled, so the SCM's recovery cannot start the old exe while its
    /// files change; `true` = automatic again. Nothing to do when the service is not installed.
    fn set_enabled(&self, on: bool) -> AppResult<()>;
    /// Stops the service and waits for `STOPPED` (`Ok` also when it is not installed).
    fn stop(&self) -> AppResult<()>;
    /// Starts the service and waits for `RUNNING`.
    fn start(&self) -> AppResult<()>;
    /// Everything between the stop and the start of an install: the files, the trusted-folder
    /// check, the data folder, the installing user, the registration. Returns the installed exe.
    fn place(&self) -> AppResult<PathBuf>;
}

/// Holds the original registration open until all files are gone. An absent
/// service may have leftovers; a replacement is never part of this removal.
pub(crate) trait Removal {
    type Start: Copy + Eq;
    const DISABLED: Self::Start;

    /// None only when absent throughout; a different binary is an error.
    fn mode(&self) -> AppResult<Option<Self::Start>>;
    fn set_mode(&self, expected: Self::Start, mode: Self::Start) -> AppResult<()>;
    /// True only after our stop of a running service reached STOPPED.
    fn stop_for_removal(&self) -> AppResult<bool>;
    fn stopped(&self) -> AppResult<bool>;
    fn restart(&self) -> AppResult<()>;
    /// Removes every WFP object of ours, strict filters included.
    fn remove_wfp(&self) -> AppResult<()>;
    /// Removes the Windows Firewall rules sing-box made for the engines (lab F-8).
    fn remove_rules(&self) -> AppResult<()>;
    /// Marks the service for deletion.
    fn delete(&self) -> AppResult<()>;
    /// Deletes the program and the data folders.
    fn remove_folders(&self) -> AppResult<()>;
}

/// Stop, place, start. A stop that did not finish only gives the old service its start type back
/// (it may still be stopping). After any later failure the service is started again — the old
/// files when nothing was replaced yet, otherwise what is there (a mixed folder refuses Tunnel
/// mode with its own reason) — so a kept "Always" block stays managed, never silently stuck; the
/// original error is returned, or [`NOT_RESTARTED`] (with the original as its source) when even
/// that start failed: then the service is stopped until Windows starts it again.
pub(crate) fn install(m: &dyn Machine) -> AppResult<PathBuf> {
    m.set_enabled(false)?;
    if let Err(err) = m.stop() {
        let _ = m.set_enabled(true);
        return Err(err);
    }
    let exe = match m.place() {
        Ok(exe) => exe,
        Err(err) => return Err(start_again(m, err)),
    };
    m.start()?;
    Ok(exe)
}

fn start_again(m: &dyn Machine, err: AppError) -> AppError {
    if let Err(e) = m.set_enabled(true) {
        tracing::warn!(error = ?e.source, "start type not restored");
    }
    match m.start() {
        Ok(()) => {
            tracing::info!("install failed; the service runs again");
            err
        }
        Err(e) => {
            tracing::error!(error = ?e.source, "install failed and the service did not start again");
            AppError::msg(ErrorKind::Internal, Msg::new(NOT_RESTARTED)).with_source(cause(err))
        }
    }
}

/// Do not remove protection, the registration or recovery data underneath a
/// service still stopping. Restore only the exact start type we changed and
/// restart only a running instance we stopped, not one already idle/disabled.
pub(crate) fn uninstall<M: Removal>(m: &M) -> AppResult<()> {
    let original = m.mode()?;
    let paused = original.map(|_| M::DISABLED);
    let changed = original.filter(|&mode| mode != M::DISABLED);
    if let Some(before) = changed {
        m.set_mode(before, M::DISABLED)?;
    }
    let confirm = || {
        if m.mode()? != paused || !m.stopped()? {
            return Err(AppError::internal(std::io::Error::other(
                "service changed during uninstall",
            )));
        }
        Ok(())
    };
    let mut restart = false;
    let guarded = (|| {
        let ours = m.stop_for_removal()?;
        confirm()?;
        restart = ours;
        m.remove_wfp().map_err(filters_kept)?;
        confirm()?;
        // Independent leftovers can still be cleaned up after a failed
        // rule cleanup. A failed delete, however, must keep the binary.
        let rules = m.remove_rules();
        confirm()?;
        m.delete()?;
        Ok(rules)
    })();
    match guarded {
        Ok(rules) => rules.and(m.remove_folders()),
        Err(err) => {
            if let Some(start) = changed
                && let Err(e) = restore(m, start, restart)
            {
                tracing::warn!(error = ?e.source, "service rollback incomplete");
            }
            Err(err)
        }
    }
}

fn restore<M: Removal>(m: &M, start: M::Start, restart: bool) -> AppResult<()> {
    if m.mode()? != Some(M::DISABLED) {
        return Ok(()); // Another administrator owns the newer choice.
    }
    m.set_mode(M::DISABLED, start)?;
    if restart && m.mode()? == Some(start) && m.stopped()? {
        m.restart()?;
    }
    Ok(())
}

/// The kept-filters error, with the WFP failure as its source.
pub fn filters_kept(err: AppError) -> AppError {
    AppError::msg(ErrorKind::Internal, Msg::new(FILTERS_KEPT)).with_source(cause(err))
}

/// The replaced error as a source: its key and its own source, as log text.
fn cause(err: AppError) -> std::io::Error {
    let key = err.user_msg().key;
    match err.source {
        Some(source) => std::io::Error::other(format!("{key}: {source:#}")),
        None => std::io::Error::other(key.to_string()),
    }
}

#[cfg(test)]
mod tests;
