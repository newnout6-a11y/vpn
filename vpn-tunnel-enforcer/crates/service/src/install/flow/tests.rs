//! The decision logic of install / uninstall against a recording fake: which steps run, in which
//! order, after which failure (reviews 4555679947 / 4555679938).
use std::cell::{Cell, RefCell};
use std::path::PathBuf;

use vpnte_base::{AppError, AppResult, ErrorKind};

use super::*;

/// Records every call; the step named in `fail` fails (each time it runs).
#[derive(Default)]
struct Fake {
    mode: Cell<Mode>,
    calls: RefCell<Vec<&'static str>>,
    fail: Vec<&'static str>,
}

impl Fake {
    fn failing(steps: &[&'static str]) -> Self {
        Self {
            fail: steps.to_vec(),
            ..Self::default()
        }
    }

    fn run(&self, step: &'static str) -> AppResult<()> {
        self.calls.borrow_mut().push(step);
        if self.fail.contains(&step) {
            Err(AppError::new(ErrorKind::Internal).with_source(std::io::Error::other(step)))
        } else {
            Ok(())
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }
}

impl Machine for Fake {
    fn set_enabled(&self, on: bool) -> AppResult<()> {
        self.run(if on { "enable" } else { "disable" })
    }
    fn stop(&self) -> AppResult<()> {
        self.run("stop")
    }
    fn start(&self) -> AppResult<()> {
        self.run("start")
    }
    fn place(&self) -> AppResult<PathBuf> {
        self.run("place").map(|()| PathBuf::from("svc.exe"))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Auto,
    Manual,
    Disabled,
}

impl Removal for Fake {
    type Start = Mode;
    const DISABLED: Mode = Mode::Disabled;

    fn mode(&self) -> AppResult<Option<Mode>> {
        Ok(Some(self.mode.get()))
    }
    fn set_mode(&self, expected: Mode, mode: Mode) -> AppResult<()> {
        assert_eq!(self.mode.get(), expected);
        self.run(match mode {
            Mode::Auto => "enable",
            Mode::Manual => "manual",
            Mode::Disabled => "disable",
        })?;
        self.mode.set(mode);
        Ok(())
    }
    fn stop_for_removal(&self) -> AppResult<bool> {
        self.run("stop")?;
        if self.fail.contains(&"reconfigured") {
            self.mode.set(Mode::Manual);
        }
        Ok(!self.fail.contains(&"idle"))
    }
    fn stopped(&self) -> AppResult<bool> {
        Ok(!self.fail.contains(&"not-stopped"))
    }
    fn restart(&self) -> AppResult<()> {
        self.start()
    }
    fn remove_wfp(&self) -> AppResult<()> {
        self.run("wfp")
    }
    fn remove_rules(&self) -> AppResult<()> {
        self.run("rules")
    }
    fn delete(&self) -> AppResult<()> {
        self.run("delete")
    }
    fn remove_folders(&self) -> AppResult<()> {
        self.run("folders")
    }
}

fn key(err: &AppError) -> String {
    err.user_msg().key.to_string()
}

#[test]
fn an_install_runs_stop_place_start() {
    let m = Fake::default();
    assert_eq!(install(&m).expect("installed"), PathBuf::from("svc.exe"));
    assert_eq!(m.calls(), ["disable", "stop", "place", "start"]);
}

/// Review 4555679947: a failure after the stop starts the service again and returns the original
/// error; nothing is placed after a stop that did not finish.
#[test]
fn a_failure_after_the_stop_starts_the_service_again() {
    let m = Fake::failing(&["place"]);
    let err = install(&m).expect_err("place failed");
    assert_eq!(m.calls(), ["disable", "stop", "place", "enable", "start"]);
    assert_eq!(err.kind, ErrorKind::Internal);
    assert_ne!(key(&err), NOT_RESTARTED, "the original error");

    let m = Fake::failing(&["stop"]);
    install(&m).expect_err("stop failed");
    assert_eq!(
        m.calls(),
        ["disable", "stop", "enable"],
        "still stopping: no start"
    );

    let m = Fake::failing(&["disable"]);
    install(&m).expect_err("nothing changed");
    assert_eq!(m.calls(), ["disable"]);
}

/// A service that cannot be started again is never a quiet failure: the error says it is stopped.
#[test]
fn a_service_that_does_not_start_again_is_reported() {
    let m = Fake::failing(&["place", "start"]);
    let err = install(&m).expect_err("place failed");
    assert_eq!(m.calls(), ["disable", "stop", "place", "enable", "start"]);
    assert_eq!(key(&err), NOT_RESTARTED);
    let source = format!("{:#}", err.source.expect("original kept as the source"));
    assert!(source.contains("place"), "{source}");
}

/// Lab F-8 (p-live2): the firewall rules sing-box made for the engines go too, after the WFP
/// objects and before the registration.
#[test]
fn an_uninstall_removes_everything() {
    let m = Fake::default();
    uninstall(&m).expect("removed");
    assert_eq!(
        m.calls(),
        ["disable", "stop", "wfp", "rules", "delete", "folders"]
    );
}

/// Review 4555679938: when the WFP clean-up fails the registration and the files stay and the
/// service runs again (a retry or its start-up removes the filters).
#[test]
fn a_failed_wfp_cleanup_keeps_the_service() {
    let m = Fake::failing(&["wfp"]);
    let err = uninstall(&m).expect_err("filters kept");
    assert_eq!(key(&err), FILTERS_KEPT);
    assert_eq!(m.calls(), ["disable", "stop", "wfp", "enable", "start"]);
}

/// A refused disable and an unconfirmed stop both leave the software,
/// recovery data and filters available. Never delete underneath a live helper.
#[test]
fn a_failed_disable_or_stop_keeps_everything() {
    let m = Fake::failing(&["disable"]);
    uninstall(&m).expect_err("disable failed");
    assert_eq!(m.calls(), ["disable"]);

    let m = Fake::failing(&["stop"]);
    let err = uninstall(&m).expect_err("stop failed");
    assert_eq!(m.calls(), ["disable", "stop", "enable"]);
    let source = format!("{:#}", err.source.expect("source"));
    assert!(source.contains("stop"), "first failure: {source}");
}

#[test]
fn a_failed_delete_keeps_the_registered_binary_and_recovery_files() {
    let m = Fake::failing(&["delete"]);
    uninstall(&m).expect_err("registration survived");
    assert_eq!(
        m.calls(),
        [
            "disable", "stop", "wfp", "rules", "delete", "enable", "start"
        ]
    );
}

/// An incidental rule cleanup error cannot prevent an already stopped,
/// unregistered helper from cleaning up the remainder of its files.
#[test]
fn failed_rule_cleanup_still_reports_the_first_error() {
    let m = Fake::failing(&["rules", "folders"]);
    let err = uninstall(&m).expect_err("rules failed");
    assert_eq!(
        m.calls(),
        ["disable", "stop", "wfp", "rules", "delete", "folders"]
    );
    let source = format!("{:#}", err.source.expect("source"));
    assert!(source.contains("rules"), "first failure: {source}");
}

#[test]
fn removal_never_clobbers_a_changed_or_disabled_start_type() {
    let m = Fake::failing(&["reconfigured"]);
    uninstall(&m).expect_err("another administrator changed the service");
    assert_eq!(m.calls(), ["disable", "stop"]);
    assert_eq!(m.mode.get(), Mode::Manual);

    let m = Fake::failing(&["not-stopped"]);
    uninstall(&m).expect_err("no longer stopped");
    assert_eq!(m.calls(), ["disable", "stop", "enable"]);

    let m = Fake::failing(&["wfp"]);
    m.mode.set(Mode::Disabled);
    uninstall(&m).expect_err("already disabled");
    assert_eq!(m.calls(), ["stop", "wfp"]);
    assert_eq!(m.mode.get(), Mode::Disabled);

    let m = Fake::failing(&["wfp", "idle"]);
    m.mode.set(Mode::Manual);
    uninstall(&m).expect_err("manual and idle");
    assert_eq!(m.calls(), ["disable", "stop", "wfp", "manual"]);
    assert_eq!(m.mode.get(), Mode::Manual);
}

#[test]
fn an_unconfirmed_restore_never_restarts_the_service() {
    let m = Fake::failing(&["wfp", "enable"]);
    let err = uninstall(&m).expect_err("rollback failed");
    assert_eq!(key(&err), FILTERS_KEPT);
    assert_eq!(m.calls(), ["disable", "stop", "wfp", "enable"]);
    assert_eq!(m.mode.get(), Mode::Disabled);
}
