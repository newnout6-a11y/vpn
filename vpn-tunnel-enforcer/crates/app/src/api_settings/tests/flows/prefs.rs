//! Instant preferences: autostart (fake `Run` value), kill switch, notifications, language and
//! theme.
use vpnte_base::ErrorKind;
use vpnte_base::i18n::Lang;
use vpnte_base::types::KillSwitchLevel;
use vpnte_core::settings::NotifyMethod;
use vpnte_ui::settings::{self as ui, SettingsApi};

use super::super::super::SettingsService;
use super::super::super::actions;
use super::super::super::test_support::FakeAutostart;
use super::{setup, until};

/// The toggle writes the per-user value, reads it back and persists the setting; the page shows
/// what Windows reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autostart_reads_back_windows() {
    let (shared, _, os, _dir) = setup("autostart", false, FakeAutostart::default());
    let api = SettingsService(shared.clone());
    assert!(api.set_autostart(true).await.expect("on"));
    assert!(*os.present.lock());
    assert!(shared.backend.settings.read(|s| s.autostart));
    until(&api.state(), |s| s.autostart).await;
    assert!(!api.set_autostart(false).await.expect("off"));
    assert!(!shared.backend.settings.read(|s| s.autostart));
    until(&api.state(), |s| !s.autostart).await;
}

/// Switched off in Task Manager: the app's part is done, the error says where the switch is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autostart_switched_off_by_the_user_is_explained() {
    let fake = FakeAutostart {
        user_off: true,
        ..FakeAutostart::default()
    };
    let (shared, _, _, _dir) = setup("autostart-off", false, fake);
    let err = SettingsService(shared)
        .set_autostart(true)
        .await
        .expect_err("not effective");
    assert_eq!(err.kind, ErrorKind::Conflict);
    assert_eq!(err.user_msg().key, "winnet.autostart.disabledByUser");
}

/// Windows refusing the write leaves the setting as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autostart_refused_by_windows_changes_nothing() {
    let fake = FakeAutostart {
        fail: true,
        ..FakeAutostart::default()
    };
    let (shared, _, _, _dir) = setup("autostart-fail", false, fake);
    let err = actions::set_autostart(&shared, true)
        .await
        .expect_err("denied");
    assert_eq!(err.kind, ErrorKind::Permission);
    assert!(!shared.backend.settings.read(|s| s.autostart));
}

/// The level goes through the tunnel and the section is re-read; strict without WFP is
/// refused and the level stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_switch_level_goes_through_the_tunnel() {
    let (shared, fake, _, _dir) = setup("kill", false, FakeAutostart::default());
    let api = SettingsService(shared);
    api.set_kill_switch_level(KillSwitchLevel::Standard)
        .await
        .expect("standard");
    let view = until(&api.kill_switch(), |k| k.level == KillSwitchLevel::Standard).await;
    assert_eq!(view.status, ui::ProtectionStatus::Armed);
    let err = api
        .set_kill_switch_level(KillSwitchLevel::Strict)
        .await
        .expect_err("needs admin");
    assert_eq!(err.kind, ErrorKind::Permission);
    assert_eq!(*fake.level.lock(), KillSwitchLevel::Standard);
    let add = api
        .add_exception(ui::ExceptionKind::Ip, "192.0.2.1".into(), "Lab".into())
        .await
        .expect_err("needs admin");
    assert_eq!(add.kind, ErrorKind::Permission);
}

/// One notification control per call, stored at once and shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notification_changes_are_stored() {
    let (shared, _, _, _dir) = setup("notify", false, FakeAutostart::default());
    let api = SettingsService(shared.clone());
    for change in [
        ui::NotificationChange::Event(ui::NotifyEvent::LeakDetected, false),
        ui::NotificationChange::Method(ui::NotifyMethod::Both),
        ui::NotificationChange::Sound(false),
        ui::NotificationChange::Enabled(false),
    ] {
        api.set_notification(change).await.expect("stored");
    }
    let s = shared.backend.settings.snapshot();
    assert!(!s.notifications.leak_detected && s.notifications.vpn_connect);
    assert_eq!(s.notifications.method, NotifyMethod::Both);
    assert!(!s.notifications.sound && !s.desktop_notifications);
    until(&api.notifications(), |n| !n.enabled && !n.sound).await;
}

/// The language is stored; a theme id must name a theme.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn language_and_theme_are_stored() {
    let (shared, _, _, _dir) = setup("lang", false, FakeAutostart::default());
    let api = SettingsService(shared.clone());
    api.set_language(Lang::En).await.expect("stored");
    assert_eq!(shared.backend.settings.read(|s| s.locale), Some(Lang::En));
    actions::set_theme(&shared, "builtin-dark".into())
        .await
        .expect("theme");
    assert_eq!(
        shared.backend.settings.read(|s| s.active_theme_id.clone()),
        "builtin-dark"
    );
    let err = actions::set_theme(&shared, "deleted".into())
        .await
        .expect_err("unknown");
    assert_eq!(err.kind, ErrorKind::Validation);
    until(&api.state(), |s| s.active_theme_id == "builtin-dark").await;
}

/// Features this build does not wire answer honestly, never with a fake result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unwired_features_report_unavailable() {
    let (shared, _, _, _dir) = setup("unwired", false, FakeAutostart::default());
    let api = SettingsService(shared);
    let conflict = |r: vpnte_base::AppResult<()>| r.expect_err("unavailable").kind;
    assert_eq!(
        conflict(api.set_location_privacy(true).await.map(drop)),
        ErrorKind::Conflict
    );
    assert_eq!(
        conflict(api.apply_browser_protection().await.map(drop)),
        ErrorKind::Conflict
    );
    assert_eq!(
        conflict(api.rotate_now().await.map(drop)),
        ErrorKind::Conflict
    );
    assert_eq!(
        conflict(api.export_config(ui::ExportMode::Redacted).await),
        ErrorKind::Conflict
    );
    assert_eq!(
        conflict(api.export_diagnostics().await.map(drop)),
        ErrorKind::Conflict
    );
    assert_eq!(conflict(api.clear_captures().await), ErrorKind::Conflict);
    assert_eq!(
        conflict(api.retry_adaptive().await.map(drop)),
        ErrorKind::Conflict
    );
    let state = api.state().borrow().clone();
    assert!(!state.location_privacy && state.browser.browsers.is_empty());
    assert_eq!(
        state.adaptive.message, None,
        "status unavailable, not idle-and-fine"
    );
}

fn complete_migration(shared: &super::Shared) {
    let marker = shared.backend.dirs.root.join("migration.json");
    std::fs::write(
        marker,
        br#"{"schemaVersion":2,"importedAt":1,"source":"none","imported":{},"locked":0,"dropped":0,"skipped":0,"inputs":{}}"#,
    ).unwrap();
}

/// Queue the startup job while a Settings action owns the lane. Only
/// the newly committed choice may be reconciled.
#[tokio::test]
async fn startup_uses_the_choice_committed_while_it_was_waiting() {
    let (shared, _, os, _dir) = setup("run-queued", false, FakeAutostart::default());
    complete_migration(&shared);
    let gate = shared.writes.lock().await;
    let waiting = actions::start_autostart(&shared, true);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        () = &mut waiting => panic!("must wait for the active settings writer"),
        () = tokio::task::yield_now() => ()
    }
    shared
        .backend
        .settings
        .update(|s| s.autostart = true)
        .unwrap();
    drop(gate);
    waiting.await;
    assert!(*os.present.lock(), "new value registered");
    assert_eq!(shared.local.lock().autostart, Some(true));
}

/// Do not delete a registration just because a fallback, incomplete or
/// changed settings document happens to look like an explicit "off".
#[tokio::test]
async fn startup_does_not_replace_an_unknown_or_uncommitted_registration() {
    let (shared, _, os, _dir) = setup("run-pending", false, FakeAutostart::default());
    *os.present.lock() = true;
    actions::start_autostart(&shared, true).await;
    assert!(*os.present.lock(), "the Electron receipt is missing");
    complete_migration(&shared);
    actions::start_autostart(&shared, false).await;
    assert!(*os.present.lock(), "isolated or dev run");
    let file = shared.backend.settings.path();
    let original = std::fs::read(file).unwrap();
    for json in [
        r#"{"schemaVersion":2}"#,
        r#"{"schemaVersion":2,"autostart":"no"}"#,
        r#"{"schemaVersion":2,"autostart":true}"#,
        r#"{"schemaVersion":999,"autostart":false}"#,
    ] {
        std::fs::write(file, json).unwrap();
        actions::start_autostart(&shared, true).await;
        assert!(*os.present.lock(), "invalid or changed setting: {json}");
        assert_eq!(std::fs::read_to_string(file).unwrap(), json);
    }
    std::fs::write(file, original).unwrap();
    actions::start_autostart(&shared, true).await;
    assert!(!*os.present.lock(), "now a committed off value");
    assert_eq!(shared.local.lock().autostart, Some(false));
}
