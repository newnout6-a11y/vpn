//! User settings: level, exceptions, switches and the maintenance reset.
use vpnte_base::types::KillSwitchLevel;

use super::{Inner, Persist, Protection, ProtectionSettings, Target, persist_failed};
use crate::wfp::backend::RemoveReport;
use crate::wfp::model::{KillSwitchException, ProtectionError, Toggles, Unconfirmed};
use crate::wfp::validate;

impl Protection {
    /// Changes the level. Entering "Always" (where it is in force) saves the choice before any
    /// effect; leaving it installs the new set, then removes the persistent one, then saves, and
    /// any failure on the way stays "Always" (fail closed). Other switches apply, then save; a
    /// failed save re-applies the previous level. A stored `strict` works as `standard` outside
    /// the helper service ([`super::Owner::keeps_always`]).
    pub fn set_level(
        &self,
        level: KillSwitchLevel,
        persist: Persist,
    ) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        let same = g.settings.level == level;
        let always = g.persistent_block(level);
        // Always is saved before applying. A repeated explicit request after
        // a failed apply must retry the missing step, not report false success.
        if same && (!always || g.last_error.is_none()) {
            return Ok(());
        }
        let mut next = g.target();
        next.settings.level = level;
        self.commit_settings(&mut g, next, persist, false)
    }

    /// Apply one complete, validated policy as one logical change. The service
    /// must not persist the new exceptions with the old level or leave toggles
    /// applied when a later step of the same request fails.
    pub fn apply_settings(
        &self,
        mut settings: ProtectionSettings,
        persist: Persist,
    ) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        settings.exceptions = g.checked_list(settings.exceptions)?;
        let mut next = g.target();
        next.settings = settings;
        self.commit_settings(&mut g, next, persist, true)
    }

    fn commit_settings(
        &self,
        g: &mut Inner,
        next: Target,
        persist: Persist,
        save_unchanged: bool,
    ) -> Result<(), ProtectionError> {
        let prev = g.target();
        let persistent = g.persistent_block(next.settings.level);
        let same = prev.settings == next.settings;
        // Entering Always is intentionally different: once accepted on disk
        // it remains the objective even when the engine is temporarily down.
        // A retry of the same level must not depend on a second write.
        if persistent && (prev.settings.level != next.settings.level || same) {
            if !same || save_unchanged {
                persist(&next.settings).map_err(persist_failed)?;
                g.settings.clone_from(&next.settings);
            }
            let (d, skipped) = g
                .plan(&next)
                .inspect_err(|e| g.last_error = Some(e.clone()))?;
            g.sync(&d, true)?;
            self.note_skipped(g, skipped);
            return Ok(());
        }
        let (d, skipped) = g.plan(&next)?;
        if let Err(e) = g.sync(&d, persistent) {
            if let Err(again) = g.restore(&prev) {
                tracing::warn!(error = %again, "restoring the previous protection failed");
            }
            return Err(e);
        }
        if let Err(e) = persist(&next.settings) {
            let err = persist_failed(e);
            return match g.restore(&prev) {
                Ok(()) => Err(err),
                Err(_) => Err(g.unconfirmed(Unconfirmed::Level)),
            };
        }
        g.settings = next.settings;
        self.note_skipped(g, skipped);
        Ok(())
    }

    /// Replaces the exception list: validated as a whole, applied to the active filters,
    /// then saved; a failed save re-applies the previous list.
    pub fn set_exceptions(
        &self,
        list: Vec<KillSwitchException>,
        persist: Persist,
    ) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        let skipped = g.replace_exceptions(list, persist)?;
        self.note_skipped(&mut g, skipped);
        Ok(())
    }

    /// Appends one exception (build it from [`validate::validate_exception`] and a new id).
    pub fn add_exception(
        &self,
        exception: KillSwitchException,
        persist: Persist,
    ) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        let mut list = g.settings.exceptions.clone();
        list.push(exception);
        let skipped = g.replace_exceptions(list, persist)?;
        self.note_skipped(&mut g, skipped);
        Ok(())
    }

    /// Removes the exception with this id.
    pub fn remove_exception(&self, id: &str, persist: Persist) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        let mut list = g.settings.exceptions.clone();
        let before = list.len();
        list.retain(|e| e.id != id);
        if list.len() == before {
            return Err(validate::ValidationError::NotFound.into());
        }
        let skipped = g.replace_exceptions(list, persist)?;
        self.note_skipped(&mut g, skipped);
        Ok(())
    }

    /// Applies new switches; the caller saves them after `Ok`. On failure the previous
    /// switches and filters stay.
    pub fn update_settings(&self, toggles: Toggles) -> Result<(), ProtectionError> {
        let mut g = self.inner.lock();
        let prev = g.target();
        let mut next = prev.clone();
        next.settings.leak_protection = toggles.leak_protection;
        next.settings.public_wifi_compat = toggles.public_wifi_compat;
        next.settings.allow_lan = toggles.allow_lan;
        match g
            .plan(&next)
            .and_then(|(d, skipped)| g.sync(&d, false).map(|()| skipped))
        {
            Ok(skipped) => {
                g.settings = next.settings;
                self.note_skipped(&mut g, skipped);
                Ok(())
            }
            Err(e) => {
                if let Err(again) = g.restore(&prev) {
                    tracing::warn!(error = %again, "restoring the previous switches failed");
                }
                Err(e)
            }
        }
    }

    /// Automatic maintenance. Unlike an explicit reset this never changes a
    /// setting, provider or sublayer. Check policy, the actual BFE rows, their
    /// owner and the result under the very same lock as session transitions.
    pub fn repair_idle(&self, expected: KillSwitchLevel) -> Result<RemoveReport, ProtectionError> {
        let mut g = self.inner.lock();
        if g.conn.in_session() || g.armed {
            return Err(ProtectionError::SessionActive);
        }
        if expected == KillSwitchLevel::Strict
            || g.settings.level != expected
            || g.level_in_force() != expected
        {
            return Err(ProtectionError::RepairRefused);
        }
        let target = g.target();
        let (desired, _) = g.plan(&target)?;
        if !desired.dynamic.is_empty() || !desired.persistent.is_empty() {
            return Err(ProtectionError::RepairRefused);
        }
        let before = g.backend.census().map_err(ProtectionError::from)?;
        if before.unconfirmed_session || before.unconfirmed_persistent {
            return Err(ProtectionError::RepairRefused);
        }
        let filters = before.dynamic.len() + before.persistent.len();
        if filters == 0 {
            return Ok(RemoveReport::default());
        }
        let owner = g.backend.provider().map_err(ProtectionError::from)?;
        if owner
            .as_ref()
            .is_none_or(|p| p.service_name.as_deref() != g.owner.service_name())
            || (g.owner.service_name().is_none()
                && (!before.persistent.is_empty() || !super::same_ids(&before.dynamic, &g.dynamic)))
        {
            return Err(ProtectionError::RepairRefused);
        }
        // Target only the enumerated IDs. A fresh row installed in the meantime
        // must make the verification fail, not be swept up by a blanket reset.
        if !before.dynamic.is_empty() {
            let lifetime = g.owner.session_lifetime();
            g.dynamic_dirty = true;
            g.backend
                .change_session(lifetime, Some(&before.dynamic), &[])
                .map_err(|e| g.wfp_failed(e))?;
        }
        if !before.persistent.is_empty() {
            g.persistent = None;
            g.backend
                .change_persistent(Some(&before.persistent), &[])
                .map_err(|e| g.wfp_failed(e))?;
        }
        let after = g.backend.census().map_err(|e| g.wfp_failed(e))?;
        if !after.dynamic.is_empty()
            || !after.persistent.is_empty()
            || after.unconfirmed_session
            || after.unconfirmed_persistent
        {
            g.last_error = Some(ProtectionError::CleanupUnverified);
            return Err(ProtectionError::CleanupUnverified);
        }
        g.dynamic.clear();
        g.dynamic_dirty = false;
        g.persistent = Some(Vec::new());
        g.bfe_running = Some(true);
        g.last_error = None;
        g.last_verified = Some(vpnte_base::types::now_ms());
        Ok(RemoveReport {
            filters,
            ..RemoveReport::default()
        })
    }

    /// "Reset network protection" (explicit `--cleanup` equivalent): deletes every object
    /// of ours; refused while a TUN session exists. An "Always" level in force is switched off
    /// and saved, since its filters are gone; if saving fails the level stays and the watchdog
    /// re-installs it (fail closed).
    pub fn reset(&self, persist: Persist) -> Result<RemoveReport, ProtectionError> {
        let mut g = self.inner.lock();
        if g.conn.in_session() {
            return Err(ProtectionError::SessionActive);
        }
        g.drop_dynamic();
        g.persistent = None;
        g.sublayer_weight = None;
        let report = match g.backend.remove_all() {
            Ok(report) => report,
            Err(e) => return Err(g.wfp_failed(e)),
        };
        g.persistent = Some(Vec::new());
        g.last_error = None;
        if g.level_in_force() == KillSwitchLevel::Strict {
            let mut next = g.settings.clone();
            next.level = KillSwitchLevel::Off;
            persist(&next)
                .map_err(persist_failed)
                .inspect_err(|e| g.last_error = Some(e.clone()))?;
            g.settings.level = KillSwitchLevel::Off;
        }
        Ok(report)
    }
}
