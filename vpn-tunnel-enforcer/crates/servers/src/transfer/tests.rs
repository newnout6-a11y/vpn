//! Interchange tests: no subscription fetcher, app state or network access.
mod batch;

use super::*;
use crate::model::tests::{TempDir, UUID_A, UUID_B, UUID_C, vless};
use crate::model::{ArchiveReason, Archived, FetchNote};
use crate::store::ServersEvent;
use serde_json::json;
use vpnte_base::ErrorKind;
use vpnte_base::types::ClientDevice;
use vpnte_core::secret::Secret;
use vpnte_profiles::model::Profile;

fn row(id: &str, profile: &Profile) -> ServerRow {
    let mut row = ServerRow::new(
        profile,
        "manual".into(),
        Origin::Manual,
        ClientDevice::Android,
        9,
    )
    .unwrap();
    row.id = id.into();
    row
}

fn sample() -> ServersDoc {
    let mut manual = ServerGroup::manual("manual".into(), 6);
    manual.name = "Мои ключи".into();
    ServersDoc {
        groups: vec![manual],
        profiles: vec![
            row("key1", &vless("First", "one.test", 443, UUID_A)),
            row("key2", &vless("Second", "two.test", 8443, UUID_B)),
        ],
        active_profile_id: Some("key1".into()),
        ..Default::default()
    }
}

fn with_subscription() -> ServersDoc {
    let mut doc = sample();
    let url = url::Url::parse("https://provider.test/SYNTHETIC-URL").unwrap();
    let mut sub = ServerGroup::subscription("sub".into(), &url, ClientDevice::Ios, 1);
    sub.headers = Some(Secret::new("X-Header: SYNTHETIC-HEADER"));
    sub.fallback = Some(Secret::new("https://alternate.test/SYNTHETIC-FALLBACK"));
    sub.controls.autoconnect = Some(true);
    sub.info.announce = Some("SYNTHETIC-ANNOUNCE".into());
    sub.send_hwid = true;
    doc.fetch_notes.insert(
        sub.id.clone(),
        FetchNote {
            said: Some("SYNTHETIC-FETCH".into()),
            ..Default::default()
        },
    );
    doc.device_ids
        .insert(sub.id.clone(), "SYNTHETIC-HWID".into());
    doc.linked.insert(sub.id.clone());
    let mut feed = row("feed", &vless("Pub", "feed.test", 443, UUID_C));
    feed.origin = Origin::Feed;
    feed.group_id = sub.id.clone();
    doc.groups.push(sub);
    doc.profiles.push(feed);
    doc
}

fn legacy(id: &str) -> Value {
    json!({"id":id,"name":"New key","protocol":"vless","server":"new.test","port":443,
           "status":"unknown","groupId":"source","clientDevice":"ios",
           "outbound":{"type":"vless","server":"new.test","server_port":443,"uuid":UUID_C,
                       "tls":{"enabled":true,"server_name":"new.test"}}})
}

fn group(id: &str) -> Value {
    json!({"id":id,"name":"Control","status":"unknown","source":"manual","importedAt":3})
}

fn items(v: &Value) -> Option<&[Value]> {
    Some(v.as_array().unwrap().as_slice())
}

#[test]
fn inventory_contains_no_user_strings_and_cannot_be_imported_as_keys() {
    let mut old = with_subscription();
    old.groups[0].name = "https://example.test/SYNTHETIC-GROUP".into();
    old.profiles[0].id = "SYNTHETIC-TOKEN".into();
    old.profiles[1].name = "SYNTHETIC-NAME".into();
    old.profiles[1].protocol = "SYNTHETIC-CODE".into();
    old.profiles[2].profile = Secret::from_stored("dpapi:v1:SYNTHETIC-LOCK".into());
    let (profiles, groups) = export(&old, false).unwrap();
    let text = format!("{profiles}{groups}");
    for secret in [
        "SYNTHETIC",
        "dpapi:",
        ".test",
        "https://",
        UUID_A,
        UUID_B,
        "First",
        "Second",
        "sourceUri",
        "outbound",
    ] {
        assert!(!text.contains(secret));
    }
    assert_eq!(profiles[0]["groupId"], groups[0]["id"]);
    for redacted in [false, true] {
        let (new, skipped) = plan(&old, items(&profiles), items(&groups), false, redacted).unwrap();
        assert_eq!(skipped, 5);
        assert!(new == old);
    }
}

#[test]
fn explicit_export_round_trips_static_keys_without_provider_state() {
    let old = with_subscription();
    let (profiles, groups) = export(&old, true).unwrap();
    let text = format!("{profiles}{groups}");
    for secret in [
        "SYNTHETIC",
        "dpapi:",
        "sourceUrl",
        "provider.test",
        "headers",
        "control",
        "autoconnect",
    ] {
        assert!(!text.contains(secret));
    }
    assert!(text.contains(UUID_A));
    assert_eq!(profiles[0]["outbound"]["uuid"], UUID_A);
    assert_eq!(groups[1]["redacted"], true);
    let (new, skipped) = plan(
        &ServersDoc::default(),
        items(&profiles),
        items(&groups),
        false,
        false,
    )
    .unwrap();
    assert_eq!(skipped, 1, "the subscription was deliberately not imported");
    assert_eq!(new.groups.len(), 1);
    assert!(new.groups[0].is_manual());
    assert_eq!(new.groups[0].name, old.groups[0].name);
    assert!(!new.groups[0].send_hwid);
    assert!(new.groups[0].headers.is_none() && new.groups[0].fallback.is_none());
    assert_eq!(new.groups[0].controls, Default::default());
    assert!(new.fetch_notes.is_empty() && new.device_ids.is_empty() && new.linked.is_empty());
    assert_eq!(new.active_profile_id, None);
    assert_eq!(new.profiles.len(), old.profiles.len());
    for r in &old.profiles {
        let got = new.row(&r.id).unwrap();
        assert_eq!(got.origin, Origin::Manual);
        assert_eq!(got.group_id, new.groups[0].id);
        assert_eq!(got.device, r.device);
        assert_eq!(got.identity(), r.identity());
        assert_eq!(got.profile().unwrap().tls, r.profile().unwrap().tls);
    }
}

#[test]
fn hidden_archived_locked_and_unusable_rows_cannot_export_their_secrets() {
    let mut old = with_subscription();
    old.groups[1].controls.hide_settings = Some(true);
    old.profiles[0].archived = Some(Archived {
        at: 1,
        reason: ArchiveReason::User,
    });
    old.profiles[1].hidden = true;
    let mut locked = row("locked", &vless("D", "four.test", 443, UUID_B));
    locked.profile = Secret::from_stored("dpapi:v1:SYNTHETIC-LOCK".into());
    old.profiles.push(locked);
    let (profiles, _) = export(&old, true).unwrap();
    assert!(
        profiles
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["redacted"] == true)
    );
    let text = profiles.to_string();
    for secret in [UUID_A, UUID_B, UUID_C, "dpapi:", ".test"] {
        assert!(!text.contains(secret));
    }
    let (new, skipped) = plan(&old, items(&profiles), None, false, false).unwrap();
    assert_eq!(skipped, 4);
    assert!(new == old);
}

#[test]
fn legacy_static_key_never_imports_url_automation_or_remote_identity() {
    let mut key = legacy("old-key");
    key["sourceUri"] = json!("https://panel.test/SYNTHETIC-SOURCE");
    key["country"] = json!("DE");
    key["countryVerifiedAt"] = json!(10);
    key["healthStatus"] = json!("online");
    key["healthCheckedAt"] = json!(11);
    let subscription = json!({"id":"source","source":"subscription","name":"External",
        "sourceUrl":"https://panel.test/SYNTHETIC-SOURCE","sendHwid":true,
        "controls":{"autoconnect":true},"fallback":"https://fallback.test"});
    let (doc, skipped) = plan(
        &ServersDoc::default(),
        Some(&[key]),
        Some(&[subscription]),
        false,
        false,
    )
    .unwrap();
    assert_eq!(skipped, 1);
    assert!(doc.active_profile_id.is_none());
    assert!(doc.groups[0].is_manual() && !doc.groups[0].send_hwid);
    assert_eq!(doc.groups.len(), 1);
    let key = doc.row(&"old-key".into()).unwrap();
    assert!(key.health.is_none() && key.country.is_none());
    assert_eq!(key.origin, Origin::Manual);
    assert_eq!(key.group_id, doc.groups[0].id);
    assert_eq!(key.device, ClientDevice::Ios);
    assert!(!key.profile.expose().unwrap().contains("panel.test"));
}

#[test]
fn partial_replace_cannot_erase_live_rows_or_accept_damaged_keys() {
    let mut old = sample();
    // Exercise invalid key parsing independently of the active-key guard.
    old.active_profile_id = Some("key2".into());
    let mut bad = vec![Value::Null, json!({"id":"key1"}), json!("not a key")];
    for (ptr, val) in [
        ("/outbound/uuid", json!("REDACTED")),
        ("/outbound/uuid", json!("dpapi:v1:SYNTHETIC-LOCK")),
        ("/outbound/uuid", Value::Null),
        ("/outbound", json!({"__vpnteLocked":true})),
        ("/server", json!("another.test")),
        ("/port", json!(0)),
        ("/protocol", json!("wireguard")),
        ("/status", json!("unsupported")),
        ("/id", json!("https://panel.test/token")),
        ("/id", json!("a".repeat(129))),
    ] {
        let mut key = legacy("key1");
        *key.pointer_mut(ptr).unwrap() = val;
        bad.push(key);
    }
    for field in ["redacted", "__vpnteLocked", "hidden"] {
        let mut key = legacy("key1");
        key[field] = true.into();
        bad.push(key);
    }
    let mut disabled = legacy("key1");
    disabled["enabled"] = false.into();
    bad.push(disabled);
    for (index, value) in bad.into_iter().enumerate() {
        let (new, skipped) =
            plan(&old, Some(&[value, legacy("good")]), None, false, false).unwrap();
        assert_eq!(skipped, 1, "fixture {index}");
        assert_eq!(new.profiles.len(), 3, "fixture {index}");
        assert!(new.profiles.starts_with(&old.profiles));
        assert_eq!(new.active_profile_id, old.active_profile_id);
        assert_eq!(new.groups, old.groups);
    }
}

#[test]
fn complete_replace_preserves_untouched_subscription_and_protected_rows() {
    let mut old = with_subscription();
    old.profiles[0].hidden = true;
    let mut locked = row("locked", &vless("Stored", "store.test", 443, UUID_A));
    locked.profile = Secret::from_stored("dpapi:v1:SYNTHETIC-LOCK".into());
    old.profiles.push(locked);
    let mut archived = row("archived", &vless("No", "removed.test", 443, UUID_B));
    archived.archived = Some(Archived {
        at: 1,
        reason: ArchiveReason::User,
    });
    old.profiles.push(archived);
    let (new, skipped) = plan(&old, Some(&[legacy("fresh")]), None, false, false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(new.groups, old.groups);
    assert_eq!(new.linked, old.linked);
    assert_eq!(new.fetch_notes, old.fetch_notes);
    assert_eq!(new.device_ids, old.device_ids);
    assert_eq!(new.active_profile_id, old.active_profile_id);
    assert!(new.row(&"key2".into()).is_none());
    assert!(new.row(&"fresh".into()).is_some());
    for id in ["key1", "feed", "locked", "archived"] {
        let p = ProfileId::from(id);
        assert!(new.row(&p) == old.row(&p));
        let (same, skipped) = plan(&old, Some(&[legacy(id)]), None, false, false).unwrap();
        assert!(same == old);
        assert_eq!(skipped, 1);
    }
}

#[test]
fn merge_and_replace_use_row_ids_not_credentials_or_endpoint() {
    let old = sample();
    let incoming = [legacy("key2"), legacy("another")];
    let (merged, skipped) = plan(&old, Some(&incoming), None, true, false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(merged.profiles.len(), 3);
    assert_eq!(merged.active_profile_id, old.active_profile_id);
    let (replaced, skipped) = plan(&old, Some(&incoming), None, false, false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(replaced.profiles.len(), 2);
    assert_eq!(replaced.active_profile_id, None);
    assert_eq!(replaced.profiles[0].id.as_str(), "key2");
    assert_eq!(replaced.profiles[1].id.as_str(), "another");
    assert_eq!(
        replaced.profiles[0].identity(),
        replaced.profiles[1].identity()
    );
    assert_ne!(old.profiles[1].identity(), replaced.profiles[0].identity());
}

#[test]
fn empty_redacted_duplicate_and_group_only_selections_are_safe() {
    let old = sample();
    let duplicate = [legacy("key1"), legacy("key1")];
    let cases: &[(&[Value], bool, u32)] = &[
        (&[], false, 0),
        (&duplicate, false, 2),
        (&[legacy("key1")], true, 1),
    ];
    for (profiles, redacted, expected) in cases {
        let (same, skipped) = plan(&old, Some(profiles), None, false, *redacted).unwrap();
        assert!(same == old);
        assert_eq!(skipped, *expected);
    }
    let (new, skipped) = plan(&old, None, Some(&[group("manual")]), false, false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(new.groups[0].name, "Control");
    assert!(new.profiles == old.profiles);
    for groups in [
        vec![group("different")],
        vec![group("manual"), group("manual")],
        vec![Value::Null],
    ] {
        let (same, skipped) = plan(&old, None, Some(&groups), false, false).unwrap();
        assert_eq!(skipped as usize, groups.len());
        assert!(same == old);
    }
    let (new, skipped) = plan(
        &old,
        Some(&[legacy("a")]),
        Some(&[group("other")]),
        false,
        false,
    )
    .unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(new.groups.len(), 1);
    assert_eq!(new.groups[0].id.as_str(), "other");
    assert_eq!(new.profiles[0].group_id, new.groups[0].id);
}

#[test]
fn explicit_export_handles_http_and_wireguard_without_lossy_fallback() {
    let http = vpnte_profiles::uri::parse_uri("https://login:FAKE-PASS@http.test:443").unwrap();
    let wg = vpnte_profiles::wg_ini::parse_wg_ini(
        "[Interface]\nPrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n\
         [Peer]\nPublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\nAllowedIPs = 10.0.0.0/16\nEndpoint = wg.test:51820\n\n\
         [Peer]\nPublicKey = Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=\nAllowedIPs = 10.1.0.0/16\nEndpoint = wg2.test:51821\n",
    ).unwrap().unwrap();
    let mut unsupported = wg.clone();
    unsupported.dial.udp_fragment = Some(true);
    let mut doc = sample();
    doc.profiles = vec![
        row("http", &http),
        row("wg", &wg),
        row("unsupported", &unsupported),
    ];
    let (out, _) = export(&doc, true).unwrap();
    assert!(out[0]["sourceUri"].is_null());
    assert!(out[0]["outbound"].is_object());
    assert!(out[1]["vpnteDocument"].is_string());
    assert_eq!(out[2]["redacted"], true);
    let (new, skipped) = plan(&ServersDoc::default(), items(&out), None, false, false).unwrap();
    assert_eq!(skipped, 1);
    for (id, p) in [("http", http), ("wg", wg)] {
        let back = new.row(&id.into()).unwrap().profile().unwrap();
        assert_eq!(back.kind, p.kind);
        assert_eq!(back.tls, p.tls);
        assert_eq!(back.identity(), p.identity());
    }
}

#[test]
fn omitted_ids_do_not_collide_with_real_references() {
    let mut old = with_subscription();
    old.groups[0].id = "group-2".into();
    old.profiles[0].group_id = "group-2".into();
    old.profiles[1].group_id = "group-2".into();
    old.profiles[0].id = "profile-2".into();
    old.profiles[1].hidden = true;
    let (profiles, groups) = export(&old, true).unwrap();
    let (new, skipped) = plan(
        &ServersDoc::default(),
        items(&profiles),
        items(&groups),
        false,
        false,
    )
    .unwrap();
    assert_eq!(skipped, 2);
    assert!(new.row(&"profile-2".into()).is_some());
    assert!(new.group(&"group-2".into()).is_some());
}

#[test]
fn legacy_disagreements_and_unspecified_addresses_do_not_replace_good_keys() {
    let mut old = sample();
    old.active_profile_id = Some("key2".into());
    let mut mixed = legacy("key1");
    mixed["sourceUri"] = json!(format!(
        "vless://{UUID_A}@new.test:443?security=tls&sni=new.test"
    ));
    let mut placeholder = legacy("key1");
    placeholder["server"] = json!("0.0.0.0");
    placeholder["outbound"]["server"] = json!("0.0.0.0");
    let mut broken = legacy("key1");
    broken["sourceUri"] = json!("vless://broken");
    for (index, value) in [mixed, placeholder, broken].into_iter().enumerate() {
        let (result, skipped) = plan(&old, Some(&[value]), None, false, false).unwrap();
        assert_eq!(skipped, 1, "fixture {index}");
        assert!(result == old);
    }
}

#[test]
fn transfer_never_retargets_selected_fallback_or_dangling_references() {
    for selected in [Some("key1"), None, Some("missing")] {
        let mut old = sample();
        old.active_profile_id = selected.map(ProfileId::from);
        for merge in [true, false] {
            let mut incoming = vec![legacy("key1"), legacy("additional")];
            let dangling = selected == Some("missing");
            if dangling {
                incoming.push(legacy("missing"));
            }
            let (new, skipped) = plan(&old, Some(&incoming), None, merge, false).unwrap();
            assert_eq!(skipped, 1 + u32::from(dangling));
            assert_eq!(new.active_profile_id, old.active_profile_id);
            assert!(new.profiles.starts_with(&old.profiles));
            assert_eq!(new.profiles.len(), 3);
            assert!(new.row(&"additional".into()).is_some());
            assert!(new.row(&"missing".into()).is_none());
        }
    }
}

#[test]
fn same_account_cannot_change_active_transport_policy_through_config_import() {
    let old = sample();
    let mut edited = old.clone();
    let mut changed = edited.profiles[0].profile().unwrap();
    changed.tls.as_mut().unwrap().insecure = true;
    edited.profiles[0].set_profile(&changed).unwrap();
    assert_eq!(old.profiles[0].identity(), edited.profiles[0].identity());
    let (keys, _) = export(&edited, true).unwrap();
    assert!(keys[0]["redacted"].is_null());
    for merge in [true, false] {
        let (new, skipped) = plan(&old, items(&keys), None, merge, false).unwrap();
        assert_eq!(skipped, 1);
        assert!(new == old);
    }
}

#[test]
fn reimporting_selected_sections_preserves_interleaved_fallback_order() {
    let mut old = with_subscription();
    old.active_profile_id = None;
    old.profiles.swap(1, 2);
    // Only the two manual entries, reversed in the file. A Replace that
    // prepends protected rows would accidentally activate the feed instead.
    let (keys, _) = export(&sample(), true).unwrap();
    let entries = [keys[1].clone(), keys[0].clone()];
    let (new, skipped) = plan(&old, Some(&entries), None, false, false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(
        crate::store::resolve_active(&new).unwrap().0.id.as_str(),
        "key1"
    );
    assert!(new == old);
}

#[test]
fn importing_our_own_backup_keeps_metadata_and_preferences() {
    let mut old = sample();
    old.profiles[0].engine = vpnte_base::types::EnginePref::Xray;
    let (profiles, groups) = export(&old, true).unwrap();
    for selected in [Some("key1"), None] {
        old.active_profile_id = selected.map(ProfileId::from);
        for merge in [true, false] {
            let (new, skipped) =
                plan(&old, items(&profiles), items(&groups), merge, false).unwrap();
            assert_eq!(skipped, 0);
            assert!(new == old);
        }
    }
}

#[test]
fn commit_is_compare_and_swap_and_round_trips_via_real_store() {
    let temp = TempDir::new();
    let servers = Servers::open(&temp.0);
    let mut events = servers.subscribe();
    let empty = servers.read(Clone::clone);
    let old = sample();
    servers.replace_if_current(&empty, &old).unwrap();
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    assert_eq!(
        events.try_recv().unwrap(),
        ServersEvent::ActiveChanged(old.active_profile_id.clone())
    );
    let generation = servers.geo_generation();
    // Replace omits the selected ID instead of repointing that ID at a new key.
    let (proposed, _) = plan(&old, Some(&[legacy("key2")]), None, false, false).unwrap();
    let (concurrent, _) = plan(&old, None, Some(&[group("manual")]), true, false).unwrap();
    servers.replace_if_current(&old, &concurrent).unwrap();
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    let err = servers.replace_if_current(&old, &proposed).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Conflict);
    assert!(events.try_recv().is_err());
    assert!(servers.read(|current| current == &concurrent));
    let (final_doc, _) = plan(&concurrent, Some(&[legacy("key2")]), None, false, false).unwrap();
    servers.replace_if_current(&concurrent, &final_doc).unwrap();
    assert!(servers.geo_generation() > generation);
    assert_eq!(events.try_recv().unwrap(), ServersEvent::Changed);
    let stored = std::fs::read_to_string(temp.0.join("profiles.json")).unwrap();
    assert!(!stored.contains(UUID_C));
    let opened = Servers::open(&temp.0);
    assert!(opened.read(|current| current == &final_doc));
    assert!(opened.active().unwrap().fallback);
    assert_eq!(opened.active().unwrap().row.id.as_str(), "key2");
}

#[test]
fn oversized_profile_or_group_list_is_rejected_before_any_mutation() {
    let old = sample();
    let oversized = vec![Value::Null; crate::parse::MAX_PROFILES + 1];
    for (rows, groups) in [
        (Some(oversized.as_slice()), None),
        (None, Some(oversized.as_slice())),
    ] {
        let err = plan(&old, rows, groups, false, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Validation);
        assert_eq!(err.user_msg().key, "servers.transfer.tooMany");
    }
}

#[test]
fn ambiguous_owners_do_not_override_a_hidden_group_or_working_key() {
    let mut old = with_subscription();
    old.groups[1].controls.hide_settings = Some(true);
    let mut duplicate = old.groups[1].clone();
    duplicate.controls.hide_settings = Some(false);
    old.groups.push(duplicate);
    for _ in 0..2 {
        assert!(export(&old, true).is_err());
        assert!(export(&old, false).is_ok());
        let err = plan(&old, Some(&[legacy("key1")]), None, false, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict);
        assert_eq!(err.user_msg().key, "servers.transfer.ambiguous");
        old.groups.truncate(2);
        old.profiles.push(old.profiles[0].clone());
    }
}
