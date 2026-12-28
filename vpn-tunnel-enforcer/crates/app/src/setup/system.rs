//! What the app put into the system, removed again: `--cleanup` (the user's emergency exit) and
//! `--setup uninstall` (installer contract). Per-user parts (tweaks with the system proxy, the
//! autostart value) need no rights. Privileged parts (our WFP objects, the old version's leftovers
//! including the `sing-tun` firewall rule) run only in an elevated process (NOADMIN §0);
//! unelevated they are reported as needing administrator rights, never as done.
use std::fmt;
use std::path::Path;

use vpnte_automation::hardening::{self, WinSystem};
use vpnte_automation::tweaks::journal::{CheckedJournal, RegHive};
use vpnte_automation::tweaks::soft::SOFT_FEATURES;
use vpnte_automation::tweaks::{Feature, RollbackReport, SoftSystem, Target};
use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, ErrorKind};
use vpnte_cleanup::legacy;
use vpnte_core::paths::DataDirs;
use vpnte_winnet::autostart::{self, AutostartState, RunValue};
use vpnte_winnet::registry::{Access, Hive, Key, View};
use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
use windows::core::HSTRING;

use crate::restore::LogonValue;

/// How one area ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Removed, or nothing was there; the text says which (ASCII).
    Done(String),
    /// Not (completely) removed; the text says what is left (ASCII).
    Failed(String),
    /// Not checked: only an elevated process may do it.
    NeedsAdmin,
}

/// One area of a cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub area: &'static str,
    pub outcome: Outcome,
}

impl Step {
    fn new(area: &'static str, outcome: Outcome) -> Self {
        Self { area, outcome }
    }

    /// Removed or nothing to remove.
    pub fn is_done(&self) -> bool {
        matches!(self.outcome, Outcome::Done(_))
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.outcome {
            Outcome::Done(text) => write!(f, "{}: done ({text})", self.area),
            Outcome::Failed(text) => write!(f, "{}: FAILED ({text})", self.area),
            Outcome::NeedsAdmin => {
                write!(f, "{}: not checked (needs administrator rights)", self.area)
            }
        }
    }
}

/// Area names as they appear in the output.
pub const AREA_FILTERS: &str = "network filters";
pub const AREA_LEGACY: &str = "old version leftovers";
pub const AREA_TWEAKS: &str = "proxy and tool settings";
pub const AREA_AUTOSTART: &str = "autostart";
pub const AREA_LOGON: &str = "logon restore";

/// Every journalled feature: the Soft session (system proxy, variables, dev tools), browser
/// policies and location privacy.
const HARDENING: [Feature; 2] = [Feature::BrowserWebRtc, Feature::LocationPrivacy];

/// An `AppError` as ASCII: kind and message key; the source may carry localized OS text.
pub fn app_err(err: &AppError) -> String {
    format!("{:?} [{}]", err.kind, err.user_msg().key)
}

/// True while an instance of the app runs in this Windows session, from any location (its
/// per-session single-instance mutex exists): the copy of the user who runs this command. Its
/// WFP session, system proxy and journal belong to it.
pub fn app_running() -> bool {
    let name = HSTRING::from(vpnte_winnet::single_instance::MUTEX_NAME);
    // SAFETY: plain call with a NUL-terminated name that outlives it.
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, &name) } {
        Ok(handle) => {
            // SAFETY: the handle was just opened by us and is closed once.
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        // Created by an elevated copy with a stricter DACL: it exists all the same.
        Err(err) => WIN32_ERROR::from_error(&err) != Some(ERROR_FILE_NOT_FOUND),
    }
}

/// Our WFP objects (persistent `strict` filters included, then sublayer and provider) and the
/// old version's system leftovers: firewall rules and profiles, its WFP sublayer, tasks, files
/// and the `sing-tun` rules of `<resources>\sing-box.exe` (crate `cleanup`). Elevated only. While
/// the old per-machine version is still installed (the per-user installer leaves it in place)
/// those are its own working parts, not leftovers: the whole step leaves them alone, the
/// `sing-tun` rule of our engine included (crate `cleanup` removes it only together).
pub fn network(resources: &Path, elevated: bool) -> Vec<Step> {
    if !elevated {
        return vec![
            Step::new(AREA_FILTERS, Outcome::NeedsAdmin),
            Step::new(AREA_LEGACY, Outcome::NeedsAdmin),
        ];
    }
    let filters = match vpnte_winnet::wfp::remove_all() {
        Ok(r) => Outcome::Done(format!(
            "{} filters removed, sublayer {}, provider {}",
            r.filters,
            gone(r.sublayer),
            gone(r.provider)
        )),
        Err(err) => Outcome::Failed(err.to_string()),
    };
    let leftovers = if machine_wide_installed() {
        Outcome::Done("left alone: the old per-machine version is still installed".into())
    } else {
        leftovers(resources)
    };
    vec![
        Step::new(AREA_FILTERS, filters),
        Step::new(AREA_LEGACY, leftovers),
    ]
}

/// Uninstall key of the old per-machine installation (electron-builder's GUID for
/// `com.vpntunnelenforcer.app`, 64-bit view, no braces: delivery §2). The per-user installer
/// writes only HKCU.
const MACHINE_WIDE_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\6ed500d7-e3cc-5276-81ea-221a0c3a3238";

/// The old per-machine version (1.x) is still installed. Its boot-recovery task, firewall rules
/// and WFP sublayer are then its working parts, not leftovers: every cleanup of crate `cleanup`
/// (start-up, maintenance, `--cleanup`, uninstall) leaves them alone. A blocking registry read.
pub fn machine_wide_installed() -> bool {
    hklm_key_present(MACHINE_WIDE_KEY)
}

/// A key exists in HKLM (64-bit view, read only). Unreadable counts as present: the old
/// version's processes and rules are touched only when it is provably gone.
fn hklm_key_present(path: &str) -> bool {
    !matches!(
        Key::open(Hive::LocalMachine, path, Access::Read, View::Bits64),
        Ok(None)
    )
}

fn leftovers(resources: &Path) -> Outcome {
    let ctx = legacy::Context {
        resources: resources.to_path_buf(),
        // Read by the start-up run only; uninstall has no strict gate (the app is going away).
        level: KillSwitchLevel::Off,
        strict_ready: false,
    };
    match legacy::uninstall(&ctx) {
        Ok(report) => {
            let failed: Vec<&str> = report
                .steps
                .iter()
                .filter(|r| r.outcome == legacy::Outcome::Failed)
                .map(|r| r.step.key())
                .collect();
            if failed.is_empty() {
                let changed = report.steps.iter().filter(|r| r.changed).count();
                Outcome::Done(format!(
                    "{changed} of {} steps changed something",
                    report.steps.len()
                ))
            } else {
                Outcome::Failed(format!("failed: {}", failed.join(", ")))
            }
        }
        Err(err) => Outcome::Failed(app_err(&err)),
    }
}

fn gone(removed: bool) -> &'static str {
    if removed { "removed" } else { "absent" }
}

/// Keep the data-folder lock until the helper finishes. A failed or uncertain
/// proxy rollback is an error, never a successful report with a false flag.
#[derive(Debug)]
pub(super) struct Tweaks {
    pub step: Step,
    pub warning: Option<String>,
    _lock: Option<vpnte_core::paths::DataLock>,
}

fn failed(reason: impl Into<String>) -> Step {
    Step::new(AREA_TWEAKS, Outcome::Failed(reason.into()))
}

fn journal_error(error: std::io::Error) -> Step {
    let action = match error.kind() {
        std::io::ErrorKind::InvalidData => {
            "invalid, unsupported or larger than 8 MiB; recover the original journal or start the app to review it"
        }
        std::io::ErrorKind::TimedOut => {
            "journal busy; let the running app or its restore helper finish"
        }
        _ => "check file access and the data folder",
    };
    failed(format!(
        "cannot verify tweaks.json / tweaks.lock ({:?}): {action}, then retry",
        error.kind()
    ))
}

/// Apply the same checked reader as the logon helper. An empty or missing
/// journal is not a license to act on an unverified historical proxy.
pub(super) fn tweaks(dirs: &DataDirs, elevated: bool) -> Result<Tweaks, Step> {
    use vpnte_automation::tweaks::{SystemProxy, WinInet};
    checked_tweaks(dirs, elevated, || WinInet.read())
}

fn checked_tweaks(
    dirs: &DataDirs,
    elevated: bool,
    read_proxy: impl FnOnce() -> std::io::Result<vpnte_winnet::sysproxy::ProxyConfig>,
) -> Result<Tweaks, Step> {
    use std::io::ErrorKind as IoError;
    match std::fs::symlink_metadata(&dirs.root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(failed(
                "data folder is not a directory; check the path and retry",
            ));
        }
        Err(e) if e.kind() == IoError::NotFound => {
            return Ok(Tweaks {
                step: Step::new(AREA_TWEAKS, Outcome::Done("nothing applied".into())),
                warning: None,
                _lock: None,
            });
        }
        Err(e) => {
            return Err(failed(format!(
                "cannot inspect the data folder ({:?}); check access and retry",
                e.kind()
            )));
        }
    }
    let guard = dirs.lock().map_err(|err| {
        if err.kind == ErrorKind::Conflict {
            failed("the data folder is in use; quit the app and retry")
        } else {
            failed(format!(
                "cannot lock the data folder ({}); check access and retry",
                app_err(&err)
            ))
        }
    })?;
    let journal = CheckedJournal::open(&dirs.root, hardening::admit).map_err(journal_error)?;
    let has_proxy = journal
        .as_ref()
        .is_some_and(|j| j.holds(&[Feature::SoftProxy]));
    let warning = super::custody::check(&dirs.root, has_proxy, read_proxy).map_err(failed)?;
    let mut report = RollbackReport::default();
    if let Some(journal) = journal {
        if journal.holds(&SOFT_FEATURES) {
            report = journal
                .rollback(&SoftSystem::current_user(), &SOFT_FEATURES)
                .map_err(journal_error)?;
        }
        if report.failed.contains(&Target::SystemProxy) {
            return Err(failed(
                "system proxy not restored; start the app to retry before uninstall",
            ));
        }
        if journal.holds(&HARDENING) {
            report.merge(
                journal
                    .rollback(&WinSystem::new(), &HARDENING)
                    .map_err(journal_error)?,
            );
        }
    }
    Ok(Tweaks {
        step: Step::new(AREA_TWEAKS, judge(&report, elevated)),
        warning,
        _lock: Some(guard),
    })
}

/// The outcome of a rollback. Unelevated, machine-wide policy values (HKLM) cannot be written:
/// when only those are left the step needs administrator rights.
fn judge(report: &RollbackReport, elevated: bool) -> Outcome {
    if report.failed.is_empty() {
        return Outcome::Done(format!(
            "{} restored, {} kept as changed since",
            report.restored.len(),
            report.kept_user_value.len()
        ));
    }
    let machine_wide = |t: &Target| {
        matches!(
            t,
            Target::Reg {
                hive: RegHive::Hklm,
                ..
            }
        )
    };
    if !elevated && report.failed.iter().all(machine_wide) {
        Outcome::NeedsAdmin
    } else if report.failed.contains(&Target::SystemProxy) {
        Outcome::Failed(format!(
            "system proxy not restored, {} value(s) in all",
            report.failed.len()
        ))
    } else {
        Outcome::Failed(format!("{} value(s) not restored", report.failed.len()))
    }
}

/// Removes the logon restore value (`crate::restore`) after the tweak rollback: nothing is left
/// for it to restore, and after an uninstall it would start a removed program at the next
/// sign-in. `None` (an overridden data dir) leaves the real key alone.
pub fn logon_value(value: Option<&LogonValue>) -> Step {
    let outcome = match value.map(LogonValue::clear) {
        None => Outcome::Done("RunOnce value left alone (data folder overridden)".into()),
        Some(Ok(removed)) => Outcome::Done(format!("RunOnce value {}", gone(removed))),
        Some(Err(err)) => Outcome::Failed(format!(
            "RunOnce value kept (0x{:08X})",
            err.code().0.cast_unsigned()
        )),
    };
    Step::new(AREA_LOGON, outcome)
}

/// Deletes this user's autostart `Run` value whatever it points at (its name is ours), and the
/// 1.x logon task when the process may (it was created elevated); then reads the value back.
pub fn autostart_value(exe: &Path) -> Step {
    let os = RunValue {
        exe: exe.to_path_buf(),
    };
    let outcome = match autostart::sync(&os, false).and_then(|_| autostart::state(exe)) {
        Ok(AutostartState::Absent) => Outcome::Done("Run value absent".into()),
        Ok(_) => Outcome::Failed("Run value still present".into()),
        Err(err) => Outcome::Failed(super::gate::os_code(&err.into())),
    };
    Step::new(AREA_AUTOSTART, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(hive: RegHive) -> Target {
        Target::Reg {
            hive,
            key: r"Software\Policies\X".into(),
            name: "V".into(),
        }
    }

    /// AT-11-005 (delivery §7.5): an empty journal changes nothing; failed records are reported;
    /// unelevated, machine-wide policy values alone mean "needs administrator rights".
    #[test]
    fn rollback_reports_are_judged_honestly() {
        let empty = RollbackReport::default();
        assert_eq!(
            judge(&empty, false),
            Outcome::Done("0 restored, 0 kept as changed since".into())
        );
        let hkcu = RollbackReport {
            restored: vec![Target::SystemProxy],
            failed: vec![reg(RegHive::Hkcu)],
            ..RollbackReport::default()
        };
        assert_eq!(
            judge(&hkcu, true),
            Outcome::Failed("1 value(s) not restored".into())
        );
        let hklm = RollbackReport {
            failed: vec![reg(RegHive::Hklm)],
            ..RollbackReport::default()
        };
        assert_eq!(judge(&hklm, false), Outcome::NeedsAdmin);
        assert!(matches!(judge(&hklm, true), Outcome::Failed(_)));
        let proxy = RollbackReport {
            failed: vec![Target::SystemProxy, reg(RegHive::Hklm)],
            ..RollbackReport::default()
        };
        assert_eq!(
            judge(&proxy, false),
            Outcome::Failed("system proxy not restored, 2 value(s) in all".into())
        );
    }

    /// Without a data folder nothing was ever applied; an empty one has an empty journal. Both
    /// stay inside a throw-away directory.
    #[test]
    fn tweaks_without_a_journal_change_nothing() {
        let base = std::env::temp_dir().join(format!("vpnte-setup-tweaks-{}", std::process::id()));
        let dirs = DataDirs::new(base.join("data"), base.join("legacy"), base.join("res"));
        let none = tweaks(&dirs, false).unwrap();
        assert_eq!(none.step.outcome, Outcome::Done("nothing applied".into()));
        assert!(none.warning.is_none());
        assert!(!dirs.root.exists(), "no data folder is created");
        std::fs::create_dir_all(&dirs.root).expect("temp data dir");
        let empty = tweaks(&dirs, false).unwrap();
        assert!(
            empty.step.is_done() && empty.warning.is_none(),
            "{}",
            empty.step
        );
        drop(empty);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn active_journal_errors_and_contention_are_not_successful_absence() {
        use vpnte_automation::tweaks::journal::LOCK_FILE;
        let base =
            std::env::temp_dir().join(format!("vpnte-setup-custody-{}", uuid::Uuid::new_v4()));
        let dirs = DataDirs::new(base.join("data"), base.join("legacy"), base.join("res"));
        std::fs::create_dir_all(&base).unwrap();
        let run = || {
            checked_tweaks(&dirs, false, || {
                panic!("no archived journal or proxy access")
            })
        };
        std::fs::write(&dirs.root, "not a directory").unwrap();
        assert!(run().is_err());
        std::fs::remove_file(&dirs.root).unwrap();
        std::fs::create_dir_all(&dirs.root).unwrap();
        let held = run().unwrap();
        assert!(run().unwrap_err().to_string().contains("in use"));
        drop(held);
        let path = dirs.root.join("tweaks.json");
        for bad in [
            "{",
            r#"{"records":[{}]}"#,
            r#"{"records":[],"schemaVersion":99}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(run().unwrap_err().to_string().contains("tweaks.json"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }
        let good = r#"{"schemaVersion":1,"records":[]}"#;
        std::fs::write(&path, good).unwrap();
        let lock = std::fs::File::create(dirs.root.join(LOCK_FILE)).unwrap();
        lock.try_lock().unwrap();
        assert!(run().unwrap_err().to_string().contains("busy"));
        drop(lock);
        assert!(run().unwrap().step.is_done());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// p-follow: `--setup uninstall` and `--cleanup` remove the logon restore value after the
    /// tweak rollback (a removed exe must not start at the next sign-in); an overridden data dir
    /// leaves the real key alone. A throw-away key stands in for `RunOnce`.
    #[test]
    fn the_logon_value_goes_after_the_rollback() {
        let key = format!(r"Software\VPNTE-Test-setup-logon-{}", std::process::id());
        let exe = std::env::current_exe().expect("test exe");
        let value = LogonValue::under(&key, &exe).expect("short command");
        value.set().expect("value written");
        let step = logon_value(Some(&value));
        assert_eq!(step.outcome, Outcome::Done("RunOnce value removed".into()));
        assert!(!value.clear().expect("key readable"), "the value is gone");
        let again = logon_value(Some(&value));
        assert_eq!(again.outcome, Outcome::Done("RunOnce value absent".into()));
        assert!(logon_value(None).is_done());
        let _ = vpnte_winnet::registry::delete_tree(Hive::CurrentUser, &key, View::Native);
    }

    /// The old per-machine installation is found by reading HKLM only; an absent key is the only
    /// "gone" (read only, no key is created).
    #[test]
    fn machine_wide_probe_reads_hklm() {
        assert!(hklm_key_present(
            r"Software\Microsoft\Windows\CurrentVersion"
        ));
        assert!(!hklm_key_present(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\VPNTE-Test-absent-0c1d"
        ));
        // The same product identity as the installer's keys.
        let script = include_str!("../../../../installer/vpnte.nsi");
        let guid = MACHINE_WIDE_KEY.rsplit('\\').next().unwrap_or_default();
        assert!(script.contains(&format!("!define APP_GUID \"{guid}\"")));
    }

    /// Output lines are plain ASCII and say what happened.
    #[test]
    fn steps_print_as_ascii_lines() {
        let lines = [
            Step::new(AREA_FILTERS, Outcome::NeedsAdmin).to_string(),
            Step::new(
                AREA_TWEAKS,
                Outcome::Failed("2 value(s) not restored".into()),
            )
            .to_string(),
            Step::new(AREA_AUTOSTART, Outcome::Done("Run value absent".into())).to_string(),
        ];
        assert_eq!(
            lines[0],
            "network filters: not checked (needs administrator rights)"
        );
        assert_eq!(
            lines[1],
            "proxy and tool settings: FAILED (2 value(s) not restored)"
        );
        assert_eq!(lines[2], "autostart: done (Run value absent)");
        assert!(lines.iter().all(|l| l.is_ascii()));
    }
}
