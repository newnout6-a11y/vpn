//! Instant preferences of the Settings page (no draft): language, theme, autostart, the kill
//! switch, notifications, the Smart RU refresh and the logs folder. Each applies at once and
//! reports its own result.
use std::sync::Arc;

use vpnte_base::i18n::Lang;
use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use vpnte_core::settings::NotificationPrefs;
use vpnte_engine::routing::rulesets::{RefreshFault, RefreshOutcome, RefreshSettings};
use vpnte_ui::settings as ui;
use vpnte_ui::theme::Theme;
use vpnte_winnet::autostart::{self, AutostartOs, AutostartState};
use vpnte_winnet::toast::{self, NotifySetting};

use super::Shared;
use super::project::{core_notify_method, theme_exists, wfp_exception_kind};
use crate::services::KillSwitchStatus;
use crate::support::{blocking, detached};

/// Stores the language the page already switched to.
pub async fn set_language(shared: &Arc<Shared>, lang: Lang) -> AppResult<()> {
    let shared = shared.clone();
    detached(async move {
        let _writes = shared.writes.lock().await;
        shared.backend.settings.update(|s| s.locale = Some(lang))
    })
    .await
}

/// Stores the active theme id and returns the theme to show; an id that names no theme is
/// refused (the old app fell back to System silently).
pub async fn set_theme(shared: &Arc<Shared>, id: String) -> AppResult<Theme> {
    let shared = shared.clone();
    detached(async move {
        let backend = &shared.backend;
        // An import may remove the selected custom theme while this action
        // waits in the settings lane. Validate the id after taking that lane.
        let _writes = shared.writes.lock().await;
        if !backend.themes.read(|t| theme_exists(t, &id)) {
            return Err(AppError::validation(Msg::new("app.settings.themeUnknown")));
        }
        backend
            .settings
            .update(|s| s.active_theme_id = id.clone())?;
        Ok(backend.themes.read(|t| t.theme(&id)))
    })
    .await
}

/// Writes or deletes the per-user `Run` value (never a task, never elevation), reads it back
/// and persists the setting; returns the state Windows reports now. An entry the user switched
/// off in Task Manager stays off: that switch is theirs, and the error says where it is.
pub async fn set_autostart(shared: &Arc<Shared>, on: bool) -> AppResult<bool> {
    let shared = shared.clone();
    detached(async move {
        let _writes = shared.writes.lock().await;
        apply_autostart(&shared, on).await
    })
    .await
}

/// [`set_autostart`] for a caller that already holds `Shared::writes` (the wizard).
pub async fn apply_autostart(shared: &Arc<Shared>, on: bool) -> AppResult<bool> {
    let worker = shared.clone();
    let state = blocking(move || {
        let settings = &worker.backend.settings;
        let os = Os(worker.autostart.as_ref());
        settings.require_writable()?;
        let previous = configured(read_registered(&os)?);
        autostart::set_checked(&os, previous, on, |value| {
            settings.update(|s| s.autostart = value)
        })?;
        os.read().map_err(|err| {
            AppError::msg(
                ErrorKind::Internal,
                Msg::new("winnet.autostart.stateUnknown"),
            )
            .with_source(err)
        })
    })
    .await;
    let shown = state.as_ref().ok().map(|s| effective(*s));
    shared.touch(|l| l.autostart = shown);
    match state? {
        s @ AutostartState::DisabledByUser { .. } if on => Err(AppError::msg(
            ErrorKind::Conflict,
            s.hint()
                .unwrap_or_else(|| Msg::new("winnet.autostart.disabledByUser")),
        )),
        s => Ok(effective(s)),
    }
}

/// A disabled entry still belongs to the user. An unknown read is neither
/// absence nor permission to recreate or erase the Run value on rollback.
fn configured(state: AutostartState) -> bool {
    matches!(
        state,
        AutostartState::Present { matches_exe: true }
            | AutostartState::DisabledByUser { matches_exe: true }
    )
}

fn read_registered(os: &Os<'_>) -> AppResult<AutostartState> {
    os.read().map_err(|err| {
        AppError::msg(
            ErrorKind::Internal,
            Msg::new("winnet.autostart.stateUnknown"),
        )
        .with_source(err)
    })
}

/// The wizard writes its settings only after the optional key import. Until
/// then stage just the verified Run change and remember the OS state to undo.
/// A user-disabled entry stays disabled and is not silently re-enabled.
pub(super) async fn stage_autostart(
    shared: &Arc<Shared>,
    enabled: bool,
) -> AppResult<(Option<bool>, bool)> {
    use autostart::{AutostartError, Step};
    let target = shared.autostart.clone();
    let result = blocking(move || {
        let os = Os(target.as_ref());
        let before = read_registered(&os)?;
        if effective(before) == enabled {
            return Ok((None, configured(before)));
        }
        if enabled && let Some(msg) = before.hint() {
            return Err(AppError::conflict(msg));
        }
        let previous = configured(before);
        // The user may have disabled startup in Task Manager while the Run
        // value was absent. Treat a newly observed disable as failed finish
        // and have set_checked put the previous registration back.
        match autostart::set_checked(&os, previous, enabled, |expected| {
            let after = read_registered(&os)?;
            if effective(after) != expected {
                return Err(AppError::conflict(
                    after
                        .hint()
                        .unwrap_or_else(|| Msg::new("winnet.autostart.stateUnknown")),
                ));
            }
            Ok(())
        }) {
            Ok(()) => Ok((Some(previous), enabled)),
            Err(AutostartError::Unchanged(Step::Persist(err))) => Err(*err),
            Err(err) => Err(err.into()),
        }
    })
    .await;
    let shown = if result.is_ok() {
        Some(enabled)
    } else {
        read_autostart(shared).await
    };
    shared.touch(|l| l.autostart = shown);
    result
}

/// Read the desired value *inside* the same lane that the wizard and
/// checkbox use. A delayed worker cannot roll back a just-completed choice
/// or publish a stale Windows read over a later one.
pub(super) async fn start_autostart(shared: &Arc<Shared>, repair: bool) {
    let _writes = shared.writes.lock().await;
    if repair {
        let worker = shared.clone();
        if let Err(err) = blocking(move || reconcile_autostart(&worker)).await {
            tracing::warn!(%err, "autostart sync failed");
        }
    }
    let actual = read_autostart(shared).await;
    shared.touch(|l| l.autostart = actual);
}

fn reconcile_autostart(shared: &Shared) -> AppResult<()> {
    use vpnte_core::settings::Settings;
    use vpnte_core::store::{Store, batch_pending};

    #[derive(serde::Deserialize)]
    struct Saved {
        autostart: bool,
    }

    let backend = &shared.backend;
    let root = &backend.dirs.root;
    // Fallback defaults, a partial 1.x import, or an unresolved batch must
    // not erase a real registration or remove the old user's logon task.
    if backend.settings.notice().is_some()
        || batch_pending(root)
        || crate::import::receipt::Marker::read(root).is_none()
    {
        return Ok(());
    }
    let enabled = backend.settings.read(|s| s.autostart);
    // Settings is intentionally lenient. Require a real, boolean, still
    // matching field in the *same* current-schema input before an OS write.
    let saved = Store::<Settings>::open_checked(root, |bytes, _| {
        serde_json::from_slice::<Saved>(bytes).is_ok_and(|s| s.autostart == enabled)
    })?;
    if saved.is_some() {
        let os = Os(shared.autostart.as_ref());
        let acted = autostart::sync(&os, enabled)
            .map_err(|err| AppError::internal(anyhow::anyhow!("autostart sync: {err}")))?;
        tracing::info!(enabled, acted, "autostart synced");
    }
    Ok(())
}

/// Reads the `Run` value for the page (on the blocking pool); `None` when unreadable.
pub async fn read_autostart(shared: &Arc<Shared>) -> Option<bool> {
    let os = shared.autostart.clone();
    let state = blocking(move || {
        os.read()
            .map_err(|err| AppError::internal(anyhow::anyhow!("autostart read: {err}")))
    })
    .await;
    match state {
        Ok(state) => Some(effective(state)),
        Err(err) => {
            tracing::warn!(error = %err, "autostart state unknown");
            None
        }
    }
}

/// Autostart counts as on only when the value starts this exe and the user has not switched it
/// off in Task Manager.
fn effective(state: AutostartState) -> bool {
    state == AutostartState::Present { matches_exe: true }
}

/// `set_checked` takes a sized `AutostartOs`; the shared one is a trait object.
struct Os<'a>(&'a (dyn AutostartOs + Send + Sync));

impl AutostartOs for Os<'_> {
    fn apply(&self, enabled: bool) -> windows::core::Result<()> {
        self.0.apply(enabled)
    }
    fn read(&self) -> windows::core::Result<AutostartState> {
        self.0.read()
    }
    fn remove_legacy_task(&self) -> windows::core::Result<bool> {
        self.0.remove_legacy_task()
    }
}

/// Applies, verifies and persists the level through the tunnel (WFP when elevated, Soft's
/// off / standard otherwise); the section is re-read either way. The journal gets the change
/// whenever the level changed: «Выкл» over a paused session stores the level before the session's
/// disconnect, which may still fail (tailsa-a5).
pub async fn set_kill_switch_level(shared: &Arc<Shared>, level: KillSwitchLevel) -> AppResult<()> {
    let shared = shared.clone();
    detached(async move {
        let _writes = shared.writes.lock().await;
        let tunnel = shared.backend.tunnel()?;
        let result = tunnel.set_kill_switch_level(level).await;
        shared.dirty.notify_one();
        if level_changed(&result, level, || tunnel.kill_switch()).await {
            crate::svc_journal::kill_switch_level(&shared.backend.dirs.root, level);
        }
        result
    })
    .await
}

/// The level is now `level`: the call went through, or it failed after the level was stored
/// (read back from `status`).
async fn level_changed<S, F>(result: &AppResult<()>, level: KillSwitchLevel, status: S) -> bool
where
    S: FnOnce() -> F,
    F: Future<Output = KillSwitchStatus>,
{
    result.is_ok() || status().await.settings.level == level
}

/// Validates, applies and persists a new exception (`Permission` without WFP).
pub async fn add_exception(
    shared: &Arc<Shared>,
    kind: ui::ExceptionKind,
    value: String,
    label: String,
) -> AppResult<()> {
    let shared = shared.clone();
    detached(async move {
        let tunnel = shared.backend.tunnel()?;
        let result = tunnel
            .add_exception(wfp_exception_kind(kind), value, label)
            .await;
        shared.dirty.notify_one();
        if let Ok(added) = &result {
            crate::svc_journal::kill_switch_exception(
                &shared.backend.dirs.root,
                &added.label,
                true,
            );
        }
        result.map(drop)
    })
    .await
}

pub async fn remove_exception(shared: &Arc<Shared>, id: String) -> AppResult<()> {
    let shared = shared.clone();
    detached(async move {
        // The event names the exception the user saw; read before it goes.
        let label = (shared.backend.protection).read(|doc| {
            let mut exceptions = doc.settings.exceptions.iter();
            exceptions.find(|e| e.id == id).map(|e| e.label.clone())
        });
        let result = shared.backend.tunnel()?.remove_exception(id).await;
        shared.dirty.notify_one();
        if let (Ok(()), Some(label)) = (&result, label) {
            crate::svc_journal::kill_switch_exception(&shared.backend.dirs.root, &label, false);
        }
        result
    })
    .await
}

/// One notification control (one field per call: no lost updates).
pub async fn set_notification(
    shared: &Arc<Shared>,
    change: ui::NotificationChange,
) -> AppResult<()> {
    let shared = shared.clone();
    detached(async move {
        let _writes = shared.writes.lock().await;
        shared.backend.settings.update(|s| match change {
            ui::NotificationChange::Enabled(on) => s.desktop_notifications = on,
            ui::NotificationChange::Event(event, on) => {
                *event_flag(&mut s.notifications, event) = on
            }
            ui::NotificationChange::Method(method) => {
                s.notifications.method = core_notify_method(method);
            }
            ui::NotificationChange::Sound(on) => s.notifications.sound = on,
        })
    })
    .await
}

fn event_flag(prefs: &mut NotificationPrefs, event: ui::NotifyEvent) -> &mut bool {
    match event {
        ui::NotifyEvent::VpnConnect => &mut prefs.vpn_connect,
        ui::NotifyEvent::VpnDisconnect => &mut prefs.vpn_disconnect,
        ui::NotifyEvent::LeakDetected => &mut prefs.leak_detected,
        ui::NotifyEvent::ProfileRotation => &mut prefs.profile_rotation,
        ui::NotifyEvent::ScheduleTriggered => &mut prefs.schedule_triggered,
        ui::NotifyEvent::ConnectionError => &mut prefs.connection_error,
    }
}

/// Re-reads whether Windows lets the app show toasts and publishes it.
pub async fn check_os_notifications(shared: &Arc<Shared>) -> AppResult<()> {
    let read = blocking(|| toast::notification_setting(toast::app_aumid())).await;
    let os = match read {
        Ok(setting) => os_state(setting),
        Err(err) => ui::OsNotifications::CheckFailed(err.user_msg()),
    };
    shared.touch(|l| l.os_notifications = os);
    Ok(())
}

pub fn os_state(setting: NotifySetting) -> ui::OsNotifications {
    match setting {
        NotifySetting::Enabled => ui::OsNotifications::Allowed,
        // No toast seen yet or no Start-menu link: Windows has not decided anything.
        NotifySetting::Unregistered => ui::OsNotifications::Unknown,
        NotifySetting::DisabledForApplication
        | NotifySetting::DisabledForUser
        | NotifySetting::DisabledByGroupPolicy
        | NotifySetting::DisabledByManifest => ui::OsNotifications::Blocked,
    }
}

/// «Снять блокировку Windows»: clears the per-app switch of this app and of the old Electron
/// ids (a per-user value), then reads the state again.
pub async fn reset_os_notification_block(shared: &Arc<Shared>) -> AppResult<ui::ResetReport> {
    let report = blocking(|| {
        let mut ids = vec![toast::app_aumid()];
        ids.extend_from_slice(toast::LEGACY_AUMIDS);
        Ok(toast::reset_os_block(&ids))
    })
    .await?;
    check_os_notifications(shared).await?;
    Ok(ui::ResetReport {
        cleared: u32::try_from(report.cleared.len()).unwrap_or(u32::MAX),
        errors: report
            .errors
            .iter()
            .map(|(_, err)| err.user_msg())
            .collect(),
    })
}

/// Forced download of the Smart RU lists with the saved settings (never the draft, U-02), through
/// the running session first (re-check item 12c).
/// Runs on the caller's task: the service's future is not `Send` (see the progress file), so it
/// cannot be spawned. Dropping it cancels the download, which the service leaves clean (a
/// generation is promoted whole or not at all).
pub async fn refresh_rule_sets(shared: &Arc<Shared>) -> AppResult<()> {
    let backend = &shared.backend;
    let mut cfg = backend.settings.read(RefreshSettings::from_settings);
    if let Ok(tunnel) = backend.tunnel() {
        cfg.session = crate::svc_tunnel::session_route(&tunnel.runtime_status().borrow());
    }
    shared.touch(|l| {
        l.rule_sets_refreshing = true;
        l.rule_sets_error = None;
    });
    let refreshing = Refreshing(shared.clone());
    let cancel = backend.shutdown.child_token();
    let outcome = backend.rule_sets.refresh(&cfg, true, &cancel).await;
    drop(refreshing);
    crate::svc_journal::smart_ru_refreshed(&backend.dirs.root, &outcome);
    if let Some(notice) = outcome.notice() {
        backend.notifier.notify(notice, None);
    }
    match outcome {
        RefreshOutcome::Fresh | RefreshOutcome::Updated { .. } => Ok(()),
        RefreshOutcome::Cancelled => Err(AppError::cancelled()),
        RefreshOutcome::Failed(fault) => {
            shared.touch(|l| l.rule_sets_error = Some(fault.msg()));
            let kind = match fault {
                RefreshFault::Download { .. } => ErrorKind::Network,
                _ => ErrorKind::Internal,
            };
            Err(AppError::msg(kind, fault.msg()))
        }
    }
}

/// Clears the page's "refreshing" flag however the refresh ends (dropped included).
struct Refreshing(Arc<Shared>);

impl Drop for Refreshing {
    fn drop(&mut self) {
        self.0.touch(|l| l.rule_sets_refreshing = false);
    }
}

/// The folder with `app.log` and the engine logs.
pub async fn open_logs_folder(shared: &Arc<Shared>) -> AppResult<()> {
    vpnte_winnet::shell::open_folder(&shared.backend.dirs.logs).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vpnte_winnet::wfp::ProtectionSettings;

    use super::*;

    fn stored(level: KillSwitchLevel) -> KillSwitchStatus {
        let settings = ProtectionSettings {
            level,
            ..ProtectionSettings::default()
        };
        KillSwitchStatus {
            settings,
            wfp: None,
        }
    }

    /// tailsa-a5: «Выкл» over a paused session stores the level, then the session's disconnect
    /// fails: the call errs, the level changed, so the journal gets it. A failure that left the
    /// old level gets nothing; a call that went through is not read back.
    #[tokio::test]
    async fn a_stored_level_reaches_the_journal_when_the_call_failed() {
        let off = KillSwitchLevel::Off;
        let failed: AppResult<()> = Err(AppError::new(ErrorKind::Internal));
        let reads = AtomicUsize::new(0);
        let read = |level| {
            reads.fetch_add(1, Ordering::SeqCst);
            std::future::ready(stored(level))
        };
        assert!(level_changed(&failed, off, || read(off)).await);
        let standard = KillSwitchLevel::Standard;
        assert!(!level_changed(&failed, off, || read(standard)).await);
        assert!(level_changed(&Ok(()), off, || read(standard)).await);
        assert_eq!(reads.load(Ordering::SeqCst), 2, "read back on errors only");
    }
}
