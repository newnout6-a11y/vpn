//! The watcher process (`--crash-watch <pid>`): one wait on the app's process handle, then the
//! rollback of what the dead app left in the tweak journal.
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use vpnte_automation::hardening;
use vpnte_automation::tweaks::journal::CheckedJournal;
use vpnte_automation::tweaks::soft::SOFT_FEATURES;
use vpnte_automation::tweaks::{RollbackReport, SoftSystem, Writer};
use vpnte_core::paths::DataDirs;

use crate::restore::LogonValue;
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
use windows::Win32::System::Threading::{
    GetCurrentProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows::core::Owned;

/// Exit code: recovery was incomplete or the journal could not be verified.
pub const EXIT_INCOMPLETE: u8 = 1;
/// Exit code: the app could not be watched (already gone, or not the process that started us).
pub const EXIT_NOT_WATCHED: u8 = 2;

/// The watcher's whole life. Writes no log: the next start rotates the app log and must not find
/// a second writer in it.
pub fn run(pid: u32) -> ExitCode {
    ExitCode::from(watch(pid))
}

/// [`run`] as a plain exit code.
pub(super) fn watch(pid: u32) -> u8 {
    let Some(app) = open_app(pid) else {
        return EXIT_NOT_WATCHED;
    };
    trim();
    // SAFETY: a valid handle with SYNCHRONIZE; the only wait, for as long as the app lives.
    if unsafe { WaitForSingleObject(*app.handle, INFINITE) } != WAIT_OBJECT_0 {
        return EXIT_NOT_WATCHED;
    }
    let Ok(dirs) = DataDirs::resolve() else {
        return EXIT_INCOMPLETE;
    };
    let logon = LogonValue::current();
    recovery_exit(roll_back(
        &dirs.root,
        SoftSystem::current_user(),
        app.writer,
        logon.as_ref(),
    ))
}

pub(super) fn recovery_exit(result: io::Result<Option<RollbackReport>>) -> u8 {
    match result {
        Ok(None) => 0,
        Ok(Some(report)) if report.is_complete() => 0,
        _ => EXIT_INCOMPLETE,
    }
}

pub(super) struct App {
    handle: Owned<HANDLE>,
    writer: Writer,
}

/// Reject a PID reused after watcher startup. Before restoring anything we
/// also match this process's exact (PID, creation time) to the journal.
pub(super) fn open_app(pid: u32) -> Option<App> {
    let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
    // SAFETY: plain call; the handle is owned at once.
    let handle = unsafe { Owned::new(OpenProcess(access, false, pid).ok()?) };
    let writer = Writer::of_process(pid, *handle).ok()?;
    (writer.started != 0 && writer.started <= Writer::current().started)
        .then_some(App { handle, writer })
}

/// The wait may last all day: hand the pages back now; Windows maps them again on wake-up.
fn trim() {
    // SAFETY: the pseudo handle of this process.
    let _ = unsafe { K32EmptyWorkingSet(GetCurrentProcess()) }.ok();
}

/// Keep the old bounded grace for another process finishing a journal write,
/// but never fall back to an unlocked or repaired snapshot after that grace.
pub(super) fn open_journal(root: &Path, grace: Duration) -> io::Result<Option<CheckedJournal>> {
    let started = Instant::now();
    loop {
        match CheckedJournal::open(root, hardening::admit) {
            Err(err) if err.kind() == io::ErrorKind::TimedOut && started.elapsed() < grace => {
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

/// The process handle was signalled. Only restore obligations belonging to
/// this exact writer; another app's journal and logon value must stay intact.
/// Keep the same checked lock until the retirement commit and logon update.
pub(super) fn roll_back(
    root: &Path,
    sys: SoftSystem,
    writer: Writer,
    logon: Option<&LogonValue>,
) -> io::Result<Option<RollbackReport>> {
    let Some(journal) = open_journal(root, Duration::from_secs(10))? else {
        return Ok(None);
    };
    if !journal.holds(&SOFT_FEATURES) {
        return Ok(None);
    }
    let owner = journal.writer().ok_or(io::ErrorKind::InvalidData)?;
    if owner.pid == 0 || owner.started == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if owner != writer {
        return Ok(None);
    }
    let report = journal.rollback(&sys, &SOFT_FEATURES)?;
    if let Some(value) = logon {
        value.follow(&report);
    }
    Ok(Some(report))
}
