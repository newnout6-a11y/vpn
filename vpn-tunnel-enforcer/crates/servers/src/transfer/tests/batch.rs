//! Real selected-file envelope, sealed server store and commit hooks. Every
//! path is private to a test and every profile is synthetic.
use super::*;
use crate::model::{CountrySource, VerifiedCountry};
use std::fs;
use vpnte_core::settings::Settings;
use vpnte_core::store::{Batch, Store, recover_batch};
use vpnte_core::transfer::{SelectedFile, encode};

fn toggle(settings: &Store<Settings>) -> (Settings, Settings) {
    let old = settings.snapshot();
    let mut next = old.clone();
    next.minimize_to_tray = !old.minimize_to_tray;
    (old, next)
}

#[test]
fn selected_bytes_restore_static_keys_with_settings_as_one_import() {
    let source = TempDir::new();
    let input = source.0.join("selected.json");
    let (profiles, groups) = export(&sample(), true).unwrap();
    let bytes = encode(&json!({"version":"2.0","redacted":false,
        "profiles":profiles,"serverGroups":groups}))
    .unwrap();
    fs::write(&input, &bytes[..]).unwrap();
    let selected = SelectedFile::open(&input, || false).unwrap();
    // The path no longer names the previewed file when the user accepts it.
    fs::write(&input, br#"{"version":"2.0","profiles":[]}"#).unwrap();
    let doc = selected.parse().unwrap();

    let target = TempDir::new();
    let servers = Servers::open(&target.0);
    let settings = Store::<Settings>::open(&target.0);
    let (before, after) = toggle(&settings);
    let mut events = servers.subscribe();
    let generation = servers.geo_generation();
    let old = servers.read(Clone::clone);
    let (next, skipped) = plan(
        &old,
        items(&doc["profiles"]),
        items(&doc["serverGroups"]),
        false,
        doc["redacted"].as_bool().unwrap(),
    )
    .unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(next.profiles.len(), 2);
    assert!(next.active_profile_id.is_none());

    let mut batch = Batch::new(&target.0);
    servers.stage_transfer(&mut batch, &old, &next).unwrap();
    batch.stage(&settings, &before, &after).unwrap();
    assert!(servers.read(|d| d == &old));
    assert!(settings.snapshot() == before);
    assert!(events.try_recv().is_err());
    assert_eq!(servers.geo_generation(), generation);
    batch.commit().unwrap();

    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert!(events.try_recv().is_err());
    assert!(servers.geo_generation() > generation);
    assert!(servers.read(|d| d == &next));
    assert!(settings.snapshot() == after);
    assert!(!recover_batch(&target.0).unwrap());
    let sealed = fs::read_to_string(target.0.join("profiles.json")).unwrap();
    assert!(sealed.contains("dpapi:v1:"));
    assert!(!sealed.contains(UUID_A) && !sealed.contains(UUID_B));
    assert!(Store::<Settings>::open(&target.0).snapshot() == after);
    assert!(Servers::open(&target.0).read(|d| d == &next));
}

#[test]
fn interrupted_or_rejected_transfer_cannot_publish_server_changes() {
    let target = TempDir::new();
    let servers = Servers::open(&target.0);
    let settings = Store::<Settings>::open(&target.0);
    let (before, after) = toggle(&settings);
    let empty = servers.read(Clone::clone);
    let old = sample();
    servers.replace_if_current(&empty, &old).unwrap();
    let mut events = servers.subscribe();
    let generation = servers.geo_generation();
    let path = target.0.join("profiles.json");
    let original = fs::read(&path).unwrap();
    let (next, _) = plan(&old, Some(&[legacy("only")]), None, false, false).unwrap();

    let mut stale = Batch::new(&target.0);
    assert_eq!(
        servers
            .stage_transfer(&mut stale, &empty, &next)
            .unwrap_err()
            .kind,
        ErrorKind::Conflict
    );
    assert!(stale.commit().is_err());
    let mut held = Batch::new(&target.0);
    servers.stage_transfer(&mut held, &old, &old).unwrap();
    let mut busy = Batch::new(&target.0);
    assert_eq!(
        servers
            .stage_transfer(&mut busy, &old, &next)
            .unwrap_err()
            .kind,
        ErrorKind::Conflict
    );
    drop(busy);
    held.commit().unwrap();
    let mut abandoned = Batch::new(&target.0);
    servers.stage_transfer(&mut abandoned, &old, &next).unwrap();
    drop(abandoned);

    // Simulate a concurrent change to the second file after staging. The
    // batch must undo the first write byte-for-byte, with no early callback.
    let mut batch = Batch::new(&target.0);
    servers.stage_transfer(&mut batch, &old, &next).unwrap();
    batch.stage(&settings, &before, &after).unwrap();
    let other = br#"{"minimizeToTray":false}"#;
    let other_path = target.0.join("settings.json");
    fs::write(&other_path, other).unwrap();
    assert_eq!(batch.commit().unwrap_err().kind, ErrorKind::Conflict);
    assert!(events.try_recv().is_err());
    assert_eq!(servers.geo_generation(), generation);
    assert!(servers.read(|d| d == &old));
    assert!(fs::read(path).unwrap() == original);
    assert_eq!(fs::read(other_path).unwrap(), other);
    assert!(!recover_batch(&target.0).unwrap());
    assert!(Servers::open(&target.0).read(|d| d == &old));
}

#[test]
fn successful_transfer_notifies_selection_and_fences_replaced_fallback() {
    let target = TempDir::new();
    let servers = Servers::open(&target.0);
    let old = sample();
    servers
        .replace_if_current(&servers.read(Clone::clone), &old)
        .unwrap();
    let mut events = servers.subscribe();
    let generation = servers.geo_generation();

    let apply = |before, next| {
        let mut batch = Batch::new(&target.0);
        servers.stage_transfer(&mut batch, before, next).unwrap();
        batch.commit().unwrap();
    };
    let (renamed, _) = plan(&old, None, Some(&[group("manual")]), true, false).unwrap();
    apply(&old, &renamed);
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert!(events.try_recv().is_err());
    assert_eq!(servers.geo_generation(), generation);

    let (fallback, _) = plan(&renamed, Some(&[legacy("only")]), None, false, false).unwrap();
    apply(&renamed, &fallback);
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert_eq!(
        events.try_recv().unwrap(),
        ServersEvent::ActiveChanged(None)
    );
    assert!(events.try_recv().is_err());
    assert!(servers.active().unwrap().fallback);
    let prior = servers.geo_generation();
    assert!(prior > generation);

    // Exercise the owner independently of the planner. Neither the
    // selection nor the effective row ID changes this time.
    let mut new = fallback.clone();
    let mut edited = row("only", &vless("Changed", "changed.test", 443, UUID_A));
    edited.group_id = new.profiles[0].group_id.clone();
    new.profiles[0] = edited;
    apply(&fallback, &new);
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert!(servers.geo_generation() > prior);
    assert!(servers.active().unwrap().fallback);
    let country = VerifiedCountry {
        iso2: vpnte_profiles::countries::Iso2::new("DE").unwrap(),
        at: 123,
        ip: None,
        source: CountrySource::ExitIp,
    };
    assert!(
        !servers
            .record_country(&"only".into(), country, prior)
            .unwrap()
    );
    assert!(events.try_recv().is_err());
    assert!(
        servers
            .record_country(&"only".into(), country, servers.geo_generation())
            .unwrap()
    );
}
