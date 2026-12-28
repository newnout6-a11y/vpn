//! Command-line paths that never open the UI (work package `app-setup`): `--version`, the
//! installer helper `--setup <command>` (contract: `installer/PROGRESS.md`), `--cleanup` and
//! `--smoke`. They run first in `main`, before the single-instance check, logging and the data
//! dir; they never show a window, a message box or a UAC prompt. Output is plain ASCII (the
//! installer decodes it as ANSI): information on stdout, one line on stderr when a command
//! fails. Exit codes: 0 success, 1 failed or refused, 2 usage error.
//!
//! The installer is per-user and runs `--setup` with the user's own token; nothing here needs or
//! asks for elevation (NOADMIN §0): the privileged parts of `--setup uninstall` and `--cleanup` run
//! only when the process happens to be elevated and are reported as needing administrator rights
//! otherwise.
use std::process::ExitCode;

use crate::args::Args;

mod custody;
pub mod gate;
pub(crate) mod links;
mod procs;
mod shell;
mod smoke;
pub mod system;
#[cfg(test)]
mod tests;

/// `Some(code)` = exit with it without opening the UI.
pub fn run(args: &Args) -> Option<ExitCode> {
    if args.version && args.setup.is_none() {
        return Some(finish(End::Done(vec![
            env!("CARGO_PKG_VERSION").to_owned(),
        ])));
    }
    command(args).map(finish)
}

/// How a command ended (the installer's exit-code table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Done: the lines go to stdout.
    Done(Vec<String>),
    /// Failed or refused: the informational lines, then the one line for stderr.
    Failed(Vec<String>, String),
    /// Unknown command, missing or invalid option: the line for stderr.
    Usage(String),
}

impl End {
    fn failed(line: impl Into<String>) -> Self {
        End::Failed(Vec::new(), line.into())
    }

    /// 0 success, 1 failed / refused, 2 usage error.
    pub fn code(&self) -> u8 {
        match self {
            End::Done(_) => 0,
            End::Failed(..) => 1,
            End::Usage(_) => 2,
        }
    }
}

/// Prints the lines and returns the exit code. A write error (the installer closed its pipe) is
/// ignored: the exit code still tells the outcome, where `println!` would panic with 101.
fn finish(end: End) -> ExitCode {
    use std::io::Write;

    let (lines, error) = match &end {
        End::Done(lines) => (lines.as_slice(), None),
        End::Failed(lines, line) => (lines.as_slice(), Some(line)),
        End::Usage(line) => (&[][..], Some(line)),
    };
    let mut out = std::io::stdout().lock();
    for line in lines {
        let _ = writeln!(out, "{}", ascii_line(line));
    }
    let _ = out.flush();
    if let Some(line) = error {
        let _ = writeln!(std::io::stderr(), "{}", ascii_line(line));
    }
    ExitCode::from(end.code())
}

/// One line of printable ASCII: anything else becomes `?` (never a second line).
fn ascii_line(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// `--setup` first (the installer's helper), then `--cleanup`, then `--smoke`.
fn command(args: &Args) -> Option<End> {
    if let Some(setup) = &args.setup {
        if args.version {
            return Some(End::Usage("Cannot combine --setup with --version".into()));
        }
        return Some(match setup {
            Err(usage) => End::Usage(usage.clone()),
            Ok(setup) => installer(setup),
        });
    }
    if args.cleanup {
        return Some(cleanup());
    }
    if args.smoke {
        return Some(match smoke::smoke(args) {
            Ok(line) => End::Done(vec![line]),
            Err(line) => End::failed(line),
        });
    }
    None
}

/// One `--setup` command. Everything comes from `--install-dir`, never from the helper's own
/// name or location (the installer runs a copy from its temp folder).
fn installer(setup: &crate::args::Setup) -> End {
    use crate::args::SetupCommand;

    let dir = setup.install_dir.as_deref();
    match setup.command {
        SetupCommand::AwaitShutdown { timeout_s } => {
            let runtime = shell::legacy_runtime_dir();
            let timeout = std::time::Duration::from_secs(u64::from(timeout_s));
            match gate::await_shutdown(&procs::RealProcesses, dir, runtime.as_deref(), timeout) {
                Ok(()) => End::Done(Vec::new()),
                Err(refusal) => End::failed(refusal.to_string()),
            }
        }
        SetupCommand::Uninstall => match dir {
            Some(dir) => uninstall(dir),
            None => End::failed("Installation path is missing; nothing was removed."),
        },
        SetupCommand::StampShortcuts => match dir.map(shell::stamp_shortcuts) {
            Some(Ok(lines)) => End::Done(lines),
            Some(Err(line)) => End::failed(line),
            None => End::failed("Installation path is missing; shortcuts not stamped."),
        },
        SetupCommand::LaunchAsUser => match dir.map(shell::launch_as_user) {
            Some(Ok(())) => End::Done(Vec::new()),
            Some(Err(line)) => End::failed(line),
            None => End::failed("Installation path is missing; not started."),
        },
        SetupCommand::RegisterLinks => match dir {
            Some(dir) => links::register(dir),
            None => End::failed("Installation path is missing; link schemes not registered."),
        },
    }
}

/// `--setup uninstall` (standalone uninstall, after `await-shutdown`): this user's tweaks with
/// the system proxy, the logon restore value, the autostart value, the link schemes recorded for
/// this exe and the jump list of our AUMID (the uninstaller deletes the links itself); our WFP
/// objects and the old version's firewall leftovers only when this process happens to be
/// elevated, else they are listed as not checked. Refused (exit 1) when an
/// elevated network cleanup fails (strict filters would keep the PC offline) or the system proxy
/// stays the app's (it would point at a dead port) or cannot be verified: the app stays installed and its next start
/// retries from the journal. Other failures are warnings. User data stays.
fn uninstall(dir: &std::path::Path) -> End {
    use system::{Outcome, Step, app_err};

    if system::app_running() {
        return End::failed(
            "VPN Tunnel Enforcer is still running; quit it and retry. Nothing was removed.",
        );
    }
    let elevated = vpnte_winnet::elevation::is_elevated();
    let dirs = match vpnte_core::paths::DataDirs::resolve() {
        Ok(dirs) => dirs,
        Err(err) => {
            return End::failed(format!(
                "Cannot locate the data folder ({}); check access and retry. Uninstall stopped.",
                app_err(&err)
            ));
        }
    };
    // Do not touch network protection, RunOnce or registration if the current
    // journal cannot be checked. Keep the data-folder lock until we return.
    let tweaks = match system::tweaks(&dirs, elevated) {
        Ok(tweaks) => tweaks,
        Err(step) => return End::failed(format!("Uninstall stopped: {step}.")),
    };
    let warn = |step: Step| {
        if step.is_done() {
            step.to_string()
        } else {
            format!("warning: {step}")
        }
    };
    let mut lines = vec![warn(tweaks.step)];
    if let Some(warning) = tweaks.warning {
        lines.push(format!("warning: {warning}"));
    }
    let network = system::network(&dir.join("resources"), elevated);
    lines.extend(network.iter().map(ToString::to_string));
    if let Some(step) = network
        .iter()
        .find(|s| matches!(s.outcome, Outcome::Failed(_)))
    {
        return End::Failed(lines, format!("Network protection cleanup failed: {step}."));
    }
    // The exe goes: a logon restore value left behind would start a removed program.
    let logon = crate::restore::LogonValue::current();
    lines.push(warn(system::logon_value(logon.as_ref())));
    lines.push(warn(system::autostart_value(&dir.join(gate::MAIN_EXE))));
    lines.push(links::uninstall_line(
        &vpnte_winnet::url_scheme::Registrar::current_user(),
        &dir.join(gate::MAIN_EXE),
    ));
    lines.push(match shell::remove_jump_list() {
        Ok(()) => "jump list: cleared".to_owned(),
        // No destinations file: nothing was ever recorded for our AUMID.
        Err(err) if err.code() == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult() => {
            "jump list: cleared".to_owned()
        }
        Err(err) => format!(
            "warning: jump list: not cleared (0x{:08X})",
            err.code().0.cast_unsigned()
        ),
    });
    End::Done(lines)
}

/// The logon restore value goes with a cleanup only once the rollback left nothing of the
/// session's tweaks: whatever failed (a locked `.gitconfig`, an unwritable variable) waits for
/// its retry at the next sign-in, as the restore module's rule says (pfollow-a4). Machine-wide
/// policies that need administrator rights are not the sign-in retry's business.
fn logon_value_goes(tweaks: &system::Step) -> bool {
    tweaks.is_done() || tweaks.outcome == system::Outcome::NeedsAdmin
}

/// `--cleanup`: removes what the app put into the system for this user (tweaks, the logon
/// restore value, autostart) and, when elevated, our WFP objects and the old version's leftovers
/// (the `sing-tun` firewall rule included). Refused while the app runs: its filters, proxy and
/// journal belong to it.
fn cleanup() -> End {
    use system::Outcome;

    if system::app_running() {
        return End::failed(
            "VPN Tunnel Enforcer is running: quit it first, then run --cleanup again. Nothing was removed.",
        );
    }
    let dirs = match vpnte_core::paths::DataDirs::resolve() {
        Ok(dirs) => dirs,
        Err(err) => {
            return End::failed(format!(
                "Cannot locate the data folder ({}); nothing was removed.",
                system::app_err(&err)
            ));
        }
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            return End::failed(format!(
                "Cannot locate this program ({}); nothing was removed.",
                gate::os_code(&err)
            ));
        }
    };
    let elevated = vpnte_winnet::elevation::is_elevated();
    let mut steps = system::network(&dirs.resources, elevated);
    let tweaks = system::tweaks(&dirs, elevated);
    let warning = tweaks.as_ref().ok().and_then(|t| t.warning.as_deref());
    let step = match &tweaks {
        Ok(t) => t.step.clone(),
        Err(step) => step.clone(),
    };
    let logon_goes = logon_value_goes(&step);
    steps.push(step);
    if logon_goes {
        let logon = crate::restore::LogonValue::current();
        steps.push(system::logon_value(logon.as_ref()));
    }
    steps.push(system::autostart_value(&exe));
    let mut lines: Vec<_> = steps.iter().map(ToString::to_string).collect();
    if let Some(warning) = warning {
        lines.push(format!("warning: {warning}"));
    }
    match steps.iter().find(|s| !s.is_done() && s.outcome != Outcome::NeedsAdmin) {
        Some(step) => End::Failed(lines, format!("Cleanup incomplete: {step}.")),
        None if steps.iter().all(system::Step::is_done) => End::Done(lines),
        None => End::Failed(
            lines,
            "Cleaned up for this user; the parts marked 'not checked' need administrator rights: run --cleanup as administrator.".to_owned(),
        ),
    }
}
