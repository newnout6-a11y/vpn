//! The projection task: re-reads every section whenever a store, the tunnel or a local fact
//! changes, and publishes only what differs (the page re-renders per changed snapshot).
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vpnte_core::settings::RuleSetMode;
use vpnte_engine::routing::rulesets::ActiveSource;
use vpnte_engine::routing::rulesets::handover::RuleSetFiles;
use vpnte_engine::routing::smart_ru::SmartRu;
use vpnte_service::proto::{RuleSetSource, RuleSetsWire};
use vpnte_tunnel::fsm::{TunnelSnapshot, TunnelState};
use vpnte_tunnel::lifecycle::SessionView;
use vpnte_ui::settings as ui;

use super::project::{self, dns_view, domains_view, kill_switch_view, notifications_view};
use super::{Shared, actions, auto, recovery, wizard};
use crate::services::{Backend, KillSwitchStatus, TunnelOps};
use crate::support::{changed, changed_opt};

/// Coalesces bursts of store events (a save writes several documents) into one projection.
const DEBOUNCE: Duration = Duration::from_millis(40);

/// Publishes the store-backed sections at once (no flash of defaults) and starts the task
/// that keeps every section current until `backend.shutdown`.
pub fn spawn(shared: &Arc<Shared>) {
    let tunnel = shared.backend.tunnel().ok().cloned();
    let (snapshot, session) = tunnel_now(tunnel.as_deref());
    publish_stores(shared, &snapshot, session.as_ref());
    let status = KillSwitchStatus {
        settings: shared.backend.protection.read(|d| d.settings.clone()),
        wfp: None,
    };
    let always = tunnel.as_deref().is_some_and(|t| t.always_available());
    publish(&shared.kill, kill_switch_view(&status, &snapshot, always));
    tokio::spawn(run(shared.clone(), tunnel));
}

async fn run(shared: Arc<Shared>, tunnel: Option<Arc<dyn TunnelOps>>) {
    let backend = shared.backend.clone();
    let mut settings = backend.settings.subscribe();
    let mut protection = backend.protection.subscribe();
    let mut rules = backend.rules.subscribe();
    let mut soft = backend.soft.subscribe();
    let mut themes = backend.themes.subscribe();
    let mut snapshot = tunnel.as_ref().map(|t| t.snapshot());
    let mut session = tunnel.as_ref().map(|t| t.session());
    let auto = shared.automation.clone();
    let mut adaptive = auto.as_ref().map(|a| a.adaptive.status());
    let mut rotation = auto.as_ref().map(|a| a.rotation.subscribe());
    let mut launch = (auto.as_ref()).and_then(|a| a.autopick.get().map(|p| p.subscribe()));
    let mut servers = backend.servers.subscribe();
    // The rule notes read Smart RU's lists, which the keeper reads after a change (fixlists-a3).
    let mut lists = super::bypass::lists_changes();

    // Facts read from Windows once at start; the actions refresh them later.
    let autostart = actions::read_autostart(&shared).await;
    shared.touch(|l| l.autostart = autostart);
    let _ = actions::check_os_notifications(&shared).await;
    if let Some(auto) = &auto {
        // Read-only, unelevated: what the browsers hold now.
        match auto.browsers.status().await {
            Ok(report) => shared.touch(|l| l.browser = Some(auto::browser_view(&report))),
            Err(e) => tracing::warn!(error = %e, "browser policies not read"),
        }
    }
    if !backend.settings.read(|s| s.first_run_complete) {
        wizard::open(&shared).await;
    }

    let mut recovery = recovery::Projection::default();
    let mut recovery_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + recovery::REFRESH,
        recovery::REFRESH,
    );
    recovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut kill_dirty = true;
    let mut recovery_due = true;
    let mut was_passive = false;
    loop {
        let (snap, sess) = tunnel_now(tunnel.as_deref());
        publish_stores(&shared, &snap, sess.as_ref());
        if (kill_dirty || recovery_due)
            && let Some(tunnel) = &tunnel
        {
            let state = recovery::read().await;
            let passive = recovery.required(&state);
            let (mut view, newly_verified) = if !passive && kill_dirty {
                let status = tunnel.kill_switch().await;
                let verified = status.wfp.as_ref().and_then(|status| {
                    (status.dynamic_filters.is_some()
                        && status.persistent_filters.is_some()
                        && status.last_verified.is_some()
                        && status.kill_switch != vpnte_winnet::wfp::KillSwitchState::Failed)
                        .then_some(status.level)
                });
                (
                    kill_switch_view(&status, &snap, tunnel.always_available()),
                    verified,
                )
            } else {
                (shared.kill.borrow().clone(), None)
            };
            if kill_dirty || was_passive || !matches!(state, recovery::Read::Known(None)) {
                recovery.set(&mut view, state, newly_verified);
            }
            publish(&shared.kill, view);
            was_passive = passive;
        }
        (kill_dirty, recovery_due) = tokio::select! {
            () = backend.shutdown.cancelled() => break,
            () = changed(&mut settings) => (false, false),
            () = changed(&mut rules) => (false, false),
            () = changed(&mut soft) => (false, false),
            () = changed(&mut themes) => (false, false),
            () = changed(&mut protection) => (true, false),
            () = changed_opt(&mut snapshot) => (true, false),
            () = changed_opt(&mut session) => (true, false),
            () = shared.dirty.notified() => (true, false),
            _ = recovery_tick.tick() => (false, true),
            () = changed_opt(&mut adaptive) => (false, false),
            () = changed_opt(&mut rotation) => (false, false),
            () = changed_opt(&mut launch) => (false, false),
            () = servers_changed(&mut servers) => (false, false),
            () = changed(&mut lists) => (false, false),
        };
        tokio::time::sleep(DEBOUNCE).await;
    }
}

/// The tunnel's published state now (idle defaults without a tunnel).
fn tunnel_now(tunnel: Option<&dyn TunnelOps>) -> (TunnelSnapshot, Option<SessionView>) {
    match tunnel {
        Some(t) => (t.snapshot().borrow().clone(), t.session().borrow().clone()),
        None => (TunnelSnapshot::default(), None),
    }
}

/// Every section that comes from stores and local facts.
fn publish_stores(shared: &Shared, snap: &TunnelSnapshot, session: Option<&SessionView>) {
    let backend = &shared.backend;
    let settings = backend.settings.snapshot();
    let lang = settings.locale.unwrap_or_else(vpnte_ui::lang::os_lang);
    let (autostart, os, refreshing, last_error, browser) = {
        let l = shared.local.lock();
        let os = l.os_notifications.clone();
        (
            l.autostart,
            os,
            l.rule_sets_refreshing,
            l.rule_sets_error.clone(),
            l.browser.clone(),
        )
    };
    let soft = backend.soft.read(|d| d.dev_targets);
    let leak = backend.protection.read(|d| d.settings.leak_protection);
    let state = ui::SettingsState {
        settings: project::settings_view(&settings, &soft, leak),
        locale: settings.locale,
        active_theme_id: settings.active_theme_id.clone(),
        // The names of the built-in themes follow the language (a switch republishes).
        themes: backend.themes.read(|doc| project::themes(doc, lang)),
        autostart: autostart.unwrap_or(false),
        // The stored choice (applied with each session); never shown without the automation.
        location_privacy: shared.automation.is_some() && settings.location_privacy,
        proxy_credentials_saved: settings
            .proxy_override
            .as_ref()
            .is_some_and(|p| p.credentials.is_some()),
        capture_consent_given: false,
        capture_used_bytes: None,
        connected: snap.state == TunnelState::Connected,
        // Rotation moves any session over a server of the list (TUN or system proxy).
        direct_session: session.is_some_and(|s| s.server_id().is_some()),
        // `message: None` = adaptive status unavailable (no automation behind the page).
        adaptive: (shared.automation.as_ref())
            .map(|a| auto::adaptive_view(&a.adaptive.status().borrow()))
            .unwrap_or_default(),
        rule_sets: rule_set_view(backend, &settings, refreshing, last_error),
        browser: browser.unwrap_or_default(),
        diagnostics_export_running: false,
        launch: super::launch::launch_view(shared.automation.as_deref(), &settings),
    };
    publish(&shared.state, state);
    let doc = backend.rules.snapshot();
    publish(&shared.dns, dns_view(&doc));
    let smart = SmartRu {
        enabled: settings.smart_ru_split,
        maps_direct: settings.smart_ru_maps_direct,
    };
    publish(&shared.domains, domains_view(&doc, smart));
    publish(&shared.notifications, notifications_view(&settings, os));
    if let Some(auto) = &shared.automation {
        let view = auto::rotation_view(&auto.rotation.config(), &backend.servers);
        publish(&shared.rotation, view);
    }
}

/// Which Smart RU lists the next engine start uses (the service's own choice rule), and a line
/// when the helper service's running Tunnel session uses others (psmart-b2).
fn rule_set_view(
    backend: &Backend,
    settings: &vpnte_core::settings::Settings,
    refreshing: bool,
    last_error: Option<vpnte_base::Msg>,
) -> ui::RuleSetView {
    let managed = settings.smart_ru_rule_set_mode == RuleSetMode::Managed;
    let active = backend.rule_sets.active(managed);
    let (active_source, managed_at) = match &active {
        Some((ActiveSource::Managed { since, .. }, _)) => (ui::RuleSource::Managed, Some(*since)),
        _ => (ui::RuleSource::Bundled, None),
    };
    let service = backend.tunnel().ok().and_then(|t| t.service_rule_sets());
    let tunnel_note = service.and_then(|report| {
        let ours = active.as_ref().and_then(|(_, dir)| RuleSetFiles::read(dir));
        tunnel_note(&report, ours.map(|files| files.digest()).as_deref())
    });
    ui::RuleSetView {
        active_source,
        managed_at,
        refreshing,
        last_error,
        tunnel_note,
    }
}

/// The line for the lists the service reports, against the digest of the app's own set (the one
/// it hands over); `None` when the service runs that very set.
fn tunnel_note(report: &RuleSetsWire, ours: Option<&str>) -> Option<vpnte_base::Msg> {
    if report.digest.is_some() && report.digest.as_deref() == ours {
        return None;
    }
    let key = match report.source {
        RuleSetSource::Pinned => "app.settings.tunnelLists.service",
        RuleSetSource::Kept => "app.settings.tunnelLists.kept",
        // Handed over at its start; the app's set changed since.
        RuleSetSource::Handed => "app.settings.tunnelLists.nextConnect",
    };
    Some(vpnte_base::Msg::new(key))
}

/// Sends `value` only when it differs from the published one.
pub fn publish<T: PartialEq>(tx: &watch::Sender<T>, value: T) {
    tx.send_if_modified(|current| {
        let differs = *current != value;
        if differs {
            *current = value;
        }
        differs
    });
}

/// A change of the server rows (the rotation's server list); a closed list never wakes again.
async fn servers_changed(
    events: &mut tokio::sync::broadcast::Receiver<vpnte_servers::store::ServersEvent>,
) {
    use tokio::sync::broadcast::error::RecvError;
    use vpnte_servers::store::ServersEvent;
    loop {
        match events.recv().await {
            Ok(ServersEvent::Changed) | Err(RecvError::Lagged(_)) => return,
            Ok(_) => {}
            Err(RecvError::Closed) => std::future::pending::<()>().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(source: RuleSetSource, digest: &str) -> RuleSetsWire {
        RuleSetsWire {
            source,
            digest: Some(digest.into()),
            refused: None,
        }
    }

    /// psmart-b2: Tunnel mode through the helper service shows one calm line only when it runs
    /// other lists than the app's own set (the service's release files, earlier lists it kept,
    /// or the app's set changed since the start); the very same set needs none.
    #[test]
    fn the_tunnel_line_names_other_lists_only() {
        let key = |r: &RuleSetsWire, ours| tunnel_note(r, ours).map(|m| m.key);
        let handed = report(RuleSetSource::Handed, "aa");
        assert_eq!(key(&handed, Some("aa")), None);
        let pinned = report(RuleSetSource::Pinned, "pp");
        assert_eq!(
            key(&pinned, Some("pp")),
            None,
            "the app runs the release files too"
        );
        assert_eq!(
            key(&pinned, Some("aa")).as_deref(),
            Some("app.settings.tunnelLists.service")
        );
        let kept = report(RuleSetSource::Kept, "kk");
        assert_eq!(
            key(&kept, Some("aa")).as_deref(),
            Some("app.settings.tunnelLists.kept")
        );
        assert_eq!(
            key(&handed, Some("bb")).as_deref(),
            Some("app.settings.tunnelLists.nextConnect")
        );
        assert_eq!(
            key(&handed, None).as_deref(),
            Some("app.settings.tunnelLists.nextConnect"),
            "the app's set could not be read: not claimed the same"
        );
    }
}
