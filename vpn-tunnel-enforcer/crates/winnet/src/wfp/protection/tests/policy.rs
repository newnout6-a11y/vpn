//! A service policy is one request, not three independently saved controls.
use super::*;

fn changed(level: KillSwitchLevel) -> ProtectionSettings {
    ProtectionSettings {
        level,
        allow_lan: false,
        public_wifi_compat: false,
        leak_protection: false,
        exceptions: vec![ip("work", "192.0.2.10")],
    }
}

#[test]
fn the_whole_policy_is_saved_once() {
    let (p, _) = with_service(KillSwitchLevel::Off);
    p.startup().unwrap();
    let store = Store::default();
    let wanted = changed(KillSwitchLevel::Standard);
    p.apply_settings(wanted.clone(), &|s| store.persist(s))
        .unwrap();
    assert_eq!(p.settings(), wanted);
    assert_eq!(*store.saved.lock(), vec![wanted]);
}

#[test]
fn a_rejected_list_cannot_apply_the_other_switches() {
    let (p, fake) = with_service(KillSwitchLevel::Standard);
    p.startup().unwrap();
    let before = p.settings();
    let store = Store::default();
    let mut next = changed(KillSwitchLevel::Off);
    next.exceptions.push(ip("duplicate", "192.0.2.10"));
    let churn = fake.0.lock().churn.len();
    assert!(p.apply_settings(next, &|s| store.persist(s)).is_err());
    assert_eq!(p.settings(), before);
    assert_eq!(fake.0.lock().churn.len(), churn);
    assert!(store.saved.lock().is_empty());
}

#[test]
fn failed_combined_save_restores_the_complete_prior_policy() {
    let (p, fake) = with_service(KillSwitchLevel::Strict);
    p.startup().unwrap();
    let store = Store::failing();
    let before = p.settings();
    let original = fake.groups(true);
    assert!(fake.has(true, "block4"));
    for wanted in [KillSwitchLevel::Off, KillSwitchLevel::Strict] {
        let err = p
            .apply_settings(changed(wanted), &|s| store.persist(s))
            .unwrap_err();
        assert!(matches!(err, ProtectionError::Persist(_)));
        assert_eq!(p.settings(), before);
        assert_eq!(fake.groups(true), original);
        assert!(!fake.has(true, "exception_ip"));
    }
}

#[test]
fn entering_always_saves_the_full_choice_before_applying_it() {
    let (p, fake) = with_service(KillSwitchLevel::Off);
    p.startup().unwrap();
    let next = changed(KillSwitchLevel::Strict);
    let store = Store::failing();
    assert!(
        p.apply_settings(next.clone(), &|s| store.persist(s))
            .is_err()
    );
    assert!(!fake.has(true, "block4"));
    assert_eq!(p.settings(), ProtectionSettings::default());
    let store = Store::default();
    fake.0.lock().fail_persistent = true;
    assert!(
        p.apply_settings(next.clone(), &|s| store.persist(s))
            .is_err()
    );
    assert_eq!(p.settings(), next);
    assert_eq!(*store.saved.lock(), vec![next.clone()]);
    fake.0.lock().fail_persistent = false;
    p.apply_settings(next, &|s| store.persist(s)).unwrap();
    assert!(fake.has(true, "block4"));
}
