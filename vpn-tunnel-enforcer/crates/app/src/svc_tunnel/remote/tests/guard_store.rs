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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_config_transaction_restores_remote_standard_without_writing_the_primary() {
    let s = service();
    let (guard, settings) = guard(&s);
    let previous = s.protection.snapshot().settings;
    let mut next = previous.clone();
    next.level = KillSwitchLevel::Standard;
    let err = tokio::task::spawn_blocking(move || {
        guard.apply_transfer(
            &previous,
            &next,
            Box::new(|_| Err(vpnte_base::AppError::new(vpnte_base::ErrorKind::Internal))),
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err.kind, vpnte_base::ErrorKind::Internal);
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Off);
    assert_eq!(settings.snapshot().kill_switch, KillSwitchLevel::Off);
    assert_eq!(s.protection.snapshot().settings.level, KillSwitchLevel::Off);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_cannot_apply_a_stale_or_implied_protection_toggle() {
    let s = service();
    let (guard, _) = guard(&s);
    let expected = s.protection.snapshot().settings;
    let mut next = expected.clone();
    next.allow_lan = !expected.allow_lan;
    for (a, b) in [(&expected, &next), (&next, &next)] {
        assert_eq!(
            guard
                .apply_transfer(a, b, Box::new(|_| panic!("not authorized")))
                .unwrap_err()
                .kind,
            vpnte_base::ErrorKind::Conflict
        );
    }
    assert_eq!(*s.kill.level.lock(), KillSwitchLevel::Off);
}
