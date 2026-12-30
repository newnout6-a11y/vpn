//! The kill switch. With the helper service installed it applies the filters (`remote`, owner
//! decision 12.11.2026) and "Always" (stored `strict`) is offered: the service keeps it across
//! app exits and reboots. Without the service, WFP [`Protection`] exists only when this process
//! is elevated; otherwise the level keeps its proxy-mode meaning (off / "If the VPN drops" act
//! through the system proxy) and every WFP-only operation answers `needs_admin()`. Where nothing
//! keeps "Always" safe, a stored `strict` works as "If the VPN drops" and choosing it is refused
//! with one calm line. Every method blocks (WFP calls, pipe calls, store writes): call them from
//! `spawn_blocking`.
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::settings::Settings;
use vpnte_core::store::Store;
use vpnte_winnet::wfp::{
    self, EnginePaths, ExceptionKind, KillSwitchException, Protection, ProtectionSettings,
    RemoveReport, Toggles,
};

use super::remote::Remote;
use crate::services::{Engines, KillSwitchStatus};
use crate::svc_core::docs::ProtectionDoc;
use crate::svc_core::needs_admin;

/// "Always" is chosen where nothing can keep it safe yet.
fn needs_service() -> AppError {
    AppError::msg(
        ErrorKind::Permission,
        Msg::new("app.tunnel.alwaysNeedsService"),
    )
}

fn sync_failed(source: AppError) -> AppError {
    AppError::conflict(Msg::new("app.tunnel.protectionSyncFailed")).with_source(source)
}

/// The kill-switch owner: keeps the protection and settings stores in step.
pub(super) struct Guard {
    // Covers the whole read / service / local-save sequence, also for
    // exception edits from outside the settings page.
    changes: parking_lot::Mutex<()>,
    pub wfp: Option<Arc<Protection>>,
    settings: Arc<Store<Settings>>,
    doc: Arc<Store<ProtectionDoc>>,
    /// "Always" can be kept safe (the helper service holds it); the lifecycle reads the same
    /// flag.
    pub always: Arc<AtomicBool>,
    /// The helper service: while it is installed the filters are its.
    remote: Remote,
}

impl Guard {
    /// The protection of an elevated process, else none. A level that differs between the two
    /// stores (a crash between the two writes) is taken from `protection.json`, the WFP model.
    /// Never fails the start: a read-only settings store keeps its value (logged), and an exe
    /// path WFP cannot use leaves the process without WFP (Hard unavailable, Soft works).
    pub fn new(
        elevated: bool,
        engines: &Engines,
        settings: Arc<Store<Settings>>,
        doc: Arc<Store<ProtectionDoc>>,
        remote: Remote,
    ) -> Self {
        let saved = doc.read(|d| d.settings.clone());
        if settings.read(|s| s.kill_switch) != saved.level
            && let Err(e) = settings.update(|s| s.kill_switch = saved.level)
        {
            tracing::warn!(error = %e, "kill-switch level not synced into settings");
        }
        // One owner of our WFP objects: with the service installed it is the service, also when
        // this process happens to be elevated.
        let wfp = if elevated && !remote.installed() {
            match self_exe() {
                Ok(exe) => {
                    let paths = EnginePaths {
                        singbox: engines.singbox.clone(),
                        xray: Some(engines.xray.clone()),
                        external_proxy: None,
                    };
                    Some(Arc::new(Protection::new(paths, exe, saved)))
                }
                Err(e) => {
                    tracing::error!(error = %e, "own exe not usable for WFP; running without it");
                    None
                }
            }
        } else {
            None
        };
        Self {
            changes: parking_lot::Mutex::new(()),
            wfp,
            settings,
            doc,
            always: Arc::new(AtomicBool::new(remote.installed())),
            remote,
        }
    }

    /// "Always" can be kept safe in this process (see the module doc).
    pub fn always_available(&self) -> bool {
        self.always.load(Ordering::Relaxed)
    }

    /// Tunnel mode can run: through the service, or in this elevated process.
    pub fn tun_available(&self) -> bool {
        self.wfp.is_some() || self.remote.installed()
    }

    /// The service was installed from Settings: "Always" is kept safe from now on.
    pub fn service_installed(&self) {
        self.always.store(true, Ordering::Relaxed);
    }

    /// The service's filters, when it is installed.
    fn service(&self) -> Option<&Remote> {
        (self.wfp.is_none() && self.remote.installed()).then_some(&self.remote)
    }

    /// Do not apply a known unsaveable change. A repair which needs only
    /// one document is not blocked by an unrelated read-only mirror.
    fn preflight(&self, next: &ProtectionSettings) -> AppResult<()> {
        if self.doc.read(|d| &d.settings != next) {
            self.doc.require_writable()?;
        }
        if self.settings.read(|s| s.kill_switch != next.level) {
            self.settings.require_writable()?;
        }
        Ok(())
    }

    fn apply_remote(&self, remote: &Remote, next: &ProtectionSettings) -> AppResult<()> {
        self.apply_remote_with(remote, next, |undo| self.save_pair(next, undo))
    }

    fn apply_remote_with(
        &self,
        remote: &Remote,
        next: &ProtectionSettings,
        publish: impl FnOnce(bool) -> AppResult<()>,
    ) -> AppResult<()> {
        let prev = self.doc.read(|d| d.settings.clone());
        self.preflight(next)?;
        // A controller slot belongs to this link only. Never replay an old
        // policy into a replacement service, or undo a newly accepted Always.
        let link = remote.losses();
        let retain = next.level == KillSwitchLevel::Strict && prev.level != next.level;
        let matched = !retain
            && prev != *next
            && remote
                .protection_status()
                .is_ok_and(|s| s.level == prev.level);
        remote.apply_protection(next.clone())?;
        if let Err(err) = publish(!retain) {
            if prev == *next {
                return Err(err);
            }
            if !matched
                || !remote
                    .protection_status()
                    .is_ok_and(|s| s.level == next.level)
                || !matches!(link.has_changed(), Ok(false))
                || remote.apply_protection(prev).is_err()
            {
                return Err(sync_failed(err));
            }
            return Err(err);
        }
        Ok(())
    }

    /// The v2 transfer UI has shown the exact change and collected explicit
    /// consent. An ordinary DNS/server import never calls a policy operation.
    /// Like the live controls, a newly confirmed Always is not silently undone.
    pub fn apply_transfer(
        &self,
        expected: &ProtectionSettings,
        next: &ProtectionSettings,
        publish: crate::services::PublishConfig,
    ) -> AppResult<()> {
        let _change = self.changes.lock();
        let stale = || AppError::conflict(Msg::new("core.transfer.stale"));
        if !self.doc.read(|d| &d.settings == expected) || next.toggles() != expected.toggles() {
            return Err(stale());
        }
        if expected == next {
            return publish(expected);
        }
        self.preflight(next)?;
        if let Some(remote) = self.service() {
            if remote.protection_status()?.level != expected.level {
                return Err(stale());
            }
            return self.apply_remote_with(remote, next, |_| publish(next));
        }
        if next.level == KillSwitchLevel::Strict || expected.level == KillSwitchLevel::Strict {
            return Err(needs_service());
        }
        if let Some(wfp) = &self.wfp {
            if &wfp.settings() != expected {
                return Err(stale());
            }
            return wfp
                .apply_settings(next.clone(), publish.as_ref())
                .map_err(AppError::from);
        }
        if next.exceptions != expected.exceptions {
            return Err(needs_admin());
        }
        publish(next)
    }

    /// For an in-process protection owner, a failed save makes it restore
    /// the previous filters; the authoritative document must agree.
    fn persist(&self, next: &ProtectionSettings) -> AppResult<()> {
        self.save_pair(next, true)
    }

    fn save_pair(&self, next: &ProtectionSettings, undo: bool) -> AppResult<()> {
        self.preflight(next)?;
        let before = if self.doc.read(|d| &d.settings != next) {
            Some(
                self.doc
                    .update(|d| std::mem::replace(&mut d.settings, next.clone()))?,
            )
        } else {
            None
        };
        if self.settings.read(|s| s.kill_switch != next.level)
            && let Err(err) = self.settings.update(|s| s.kill_switch = next.level)
        {
            if undo && let Some(previous) = before {
                let restored = self.doc.update(|d| {
                    if d.settings != *next {
                        return false;
                    }
                    d.settings = previous;
                    true
                });
                if !matches!(restored, Ok(true)) {
                    return Err(sync_failed(err));
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn wfp(&self) -> AppResult<&Arc<Protection>> {
        self.wfp.as_ref().ok_or_else(needs_admin)
    }

    /// Start-up: "Always" filters set where they are kept safe, persistent leftovers removed.
    pub fn startup(&self) -> AppResult<()> {
        match &self.wfp {
            Some(p) => p.startup().map_err(AppError::from),
            None => Ok(()),
        }
    }

    /// Saved settings only (no read-back).
    pub fn saved_status(&self) -> KillSwitchStatus {
        KillSwitchStatus {
            settings: self.doc.read(|d| d.settings.clone()),
            wfp: None,
        }
    }

    /// Saved settings plus, with WFP (here or in the service), a fresh read-back.
    pub fn status(&self) -> KillSwitchStatus {
        let wfp = match self.service() {
            Some(remote) => remote
                .protection_status()
                .inspect_err(|e| tracing::warn!(error = %e, "service kill-switch read failed"))
                .ok(),
            None => self.wfp.as_ref().map(|p| p.status()),
        };
        KillSwitchStatus {
            settings: self.doc.read(|d| d.settings.clone()),
            wfp,
        }
    }

    /// Applies and persists `level`. "Always" only where it can be kept safe (the helper
    /// service); without WFP the other levels act through the system proxy (proxy mode). A
    /// refused level puts the saved one back into the settings (the caller may have written it).
    pub fn set_level(&self, level: KillSwitchLevel) -> AppResult<()> {
        let _change = self.changes.lock();
        let result = match &self.wfp {
            _ if level == KillSwitchLevel::Strict && !self.always_available() => {
                Err(needs_service())
            }
            Some(p) => p
                .set_level(level, &|s| self.persist(s))
                .map_err(AppError::from),
            None if self.service().is_some() => {
                let mut next = self.doc.read(|d| d.settings.clone());
                next.level = level;
                self.apply_remote(&self.remote, &next)
            }
            None => {
                let mut next = self.doc.read(|d| d.settings.clone());
                next.level = level;
                self.persist(&next)
            }
        };
        if result.is_err() {
            let saved = self.doc.read(|d| d.settings.level);
            if self.settings.read(|s| s.kill_switch != saved)
                && let Err(e) = self.settings.update(|s| {
                    if s.kill_switch == level {
                        s.kill_switch = saved;
                    }
                })
            {
                tracing::warn!(error = %e, "kill-switch level not restored in settings");
            }
        }
        result
    }

    /// Applies and persists the protection switches; `true` when leak protection changed (the
    /// TUN form follows it, so a running TUN session must restart).
    pub fn set_toggles(&self, toggles: Toggles) -> AppResult<bool> {
        let _change = self.changes.lock();
        let mut next = self.doc.read(|d| d.settings.clone());
        let changed = next.leak_protection != toggles.leak_protection;
        next.leak_protection = toggles.leak_protection;
        next.public_wifi_compat = toggles.public_wifi_compat;
        next.allow_lan = toggles.allow_lan;
        if let Some(remote) = self.service() {
            self.apply_remote(remote, &next)?;
        } else {
            let p = self.wfp()?;
            self.preflight(&next)?;
            p.apply_settings(next, &|s| self.persist(s))?;
        }
        Ok(changed)
    }

    /// Validates, applies and persists a new exception with a fresh id. A broad network is no
    /// reason to stop or warn: the settings page shows a hint under it (research 5.8).
    pub fn add_exception(
        &self,
        kind: ExceptionKind,
        value: &str,
        label: &str,
    ) -> AppResult<KillSwitchException> {
        let _change = self.changes.lock();
        let remote = self.service();
        let local = match remote {
            Some(_) => None,
            None => Some(self.wfp()?),
        };
        let (target, label) = wfp::validate_exception(kind, value, label)?;
        let exception = KillSwitchException {
            id: uuid::Uuid::new_v4().simple().to_string(),
            target,
            label,
        };
        match (remote, local) {
            (Some(remote), _) => {
                let mut next = self.doc.read(|d| d.settings.clone());
                next.exceptions.push(exception.clone());
                self.apply_remote(remote, &next)?;
            }
            (None, Some(p)) => p.add_exception(exception.clone(), &|s| self.persist(s))?,
            (None, None) => return Err(needs_admin()),
        }
        Ok(exception)
    }

    /// Removes the exception `id`, applies and persists the list.
    pub fn remove_exception(&self, id: &str) -> AppResult<()> {
        let _change = self.changes.lock();
        if let Some(remote) = self.service() {
            let mut next = self.doc.read(|d| d.settings.clone());
            next.exceptions.retain(|e| e.id != id);
            return self.apply_remote(remote, &next);
        }
        let p = self.wfp()?;
        Ok(p.remove_exception(id, &|s| self.persist(s))?)
    }

    /// Policy can change while Maintenance waits for the lane. Check both
    /// saved levels again, then let the actual WFP owner make the final decision.
    pub fn repair_filters(&self, expected: KillSwitchLevel) -> AppResult<RemoveReport> {
        let _change = self.changes.lock();
        if expected == KillSwitchLevel::Strict
            || self.doc.read(|d| d.settings.level) != expected
            || self.settings.read(|s| s.kill_switch) != expected
        {
            return Err(wfp::ProtectionError::RepairRefused.into());
        }
        if let Some(remote) = self.service() {
            return remote.cleanup(wfp::FilterCleanup::RepairIdle { expected });
        }
        Ok(self.wfp()?.repair_idle(expected)?)
    }

    /// Removes every filter of ours (outside a session: `Conflict` during one). An "Always" in
    /// force goes off with its filters; the saved level follows what now holds.
    pub fn release(&self) -> AppResult<RemoveReport> {
        let _change = self.changes.lock();
        if let Some(remote) = self.service() {
            let report = remote.cleanup(wfp::FilterCleanup::Manual)?;
            let level = remote.protection_status()?.level;
            if self.doc.read(|d| d.settings.level) != level {
                let mut next = self.doc.read(|d| d.settings.clone());
                next.level = level;
                // Explicit cleanup already succeeded: never roll it back.
                self.save_pair(&next, false).map_err(sync_failed)?;
            }
            return Ok(report);
        }
        let p = self.wfp()?;
        Ok(p.reset(&|s| self.persist(s))?)
    }

    /// App exit: closes the dynamic session ("Always" filters, where in force, stay).
    pub fn shutdown(&self) {
        if let Some(p) = &self.wfp {
            p.shutdown();
        }
    }
}

/// This executable in the spelling WFP app ids match (canonical long path, no `\\?\`).
fn self_exe() -> AppResult<PathBuf> {
    let exe = std::env::current_exe().map_err(AppError::internal)?;
    let real = std::fs::canonicalize(&exe).unwrap_or(exe);
    let text = real.to_string_lossy();
    Ok(wfp::canonical_exe(
        text.strip_prefix(r"\\?\").unwrap_or(&text),
    )?)
}
