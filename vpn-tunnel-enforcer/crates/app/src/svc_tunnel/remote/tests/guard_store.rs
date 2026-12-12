//! Store faults after a successful reply from the fake service on our
//! private test pipe. No kernel filters, real network or machine registry.
use super::*;
use crate::services::Engines;
use crate::svc_tunnel::guard::Guard;
use vpnte_core::settings::Settings;

fn guard(s: &Service) -> (Guard, Arc<Store<Settings>>) {
    let settings = Arc::new(Store::<Settings>::open(&s._dir.0));
    let engines = Engines {
        singbox: s._dir.0.join("absent-a.exe"),
        xray: s._dir.0.join("absent-b.exe"),
    };
    let guard = Guard::new(
        false,
        &engines,
        settings.clone(),
        s.protection.clone(),
        remote(s),
    );
    (guard, settings)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_mirror_failure_restores_both_service_and_primary() {
    let s = service();
    let (guard, settings) = guard(&s);
    std::fs::create_dir(settings.path()).unwrap();
    let guard = tokio::task::spawn_blocking(move || {
        let err = guard.set_level(KillSwitchLevel::Standard).unwrap_err();
        assert_eq!(err.user_msg().key, "core.store.writeFailed");
        guard
    })
    .await
    .unwrap();
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Off);
    assert_eq!(s.protection.snapshot().settings.level, KillSwitchLevel::Off);
    assert_eq!(settings.snapshot().kill_switch, KillSwitchLevel::Off);
    assert_eq!(
        Store::<ProtectionDoc>::open(&s._dir.0)
            .snapshot()
            .settings
            .level,
        KillSwitchLevel::Off
    );
    std::fs::remove_dir(settings.path()).unwrap();
    tokio::task::spawn_blocking(move || guard.set_level(KillSwitchLevel::Standard))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Standard);
    assert_eq!(
        s.protection.snapshot().settings.level,
        KillSwitchLevel::Standard
    );
    assert_eq!(settings.snapshot().kill_switch, KillSwitchLevel::Standard);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_local_mirror_does_not_disable_confirmed_always() {
    let s = service();
    let (guard, settings) = guard(&s);
    std::fs::create_dir(settings.path()).unwrap();
    let err = tokio::task::spawn_blocking(move || guard.set_level(KillSwitchLevel::Strict))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.user_msg().key, "app.tunnel.protectionSyncFailed");
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Strict);
    assert_eq!(
        s.protection.snapshot().settings.level,
        KillSwitchLevel::Strict
    );
    assert_eq!(settings.snapshot().kill_switch, KillSwitchLevel::Off);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_primary_write_does_not_leave_the_service_changed() {
    let s = service();
    let (guard, settings) = guard(&s);
    std::fs::create_dir(s.protection.path()).unwrap();
    let err = tokio::task::spawn_blocking(move || guard.set_level(KillSwitchLevel::Standard))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.user_msg().key, "core.store.writeFailed");
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Off);
    assert_eq!(s.protection.snapshot().settings.level, KillSwitchLevel::Off);
    assert_eq!(settings.snapshot().kill_switch, KillSwitchLevel::Off);
}
