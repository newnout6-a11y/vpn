//! Synthetic v2 payloads, following Electron's configManager / ipc-types contract.
//! No timers, files, profiles, system proxy or network.
use super::*;

fn ids() -> Vec<String> {
    ["p1", "p2", "p3"].map(str::to_owned).to_vec()
}

fn schedule(id: &str, mode: &str) -> Value {
    json!({
        "id": id, "name": format!("Schedule {id}"), "enabled": true,
        "days": [1, 2, 3], "startTime": "09:00", "endTime": "17:00",
        "profileId": "p1", "mode": mode,
    })
}

fn original() -> Schedules {
    Schedules {
        schedules: vec![serde_json::from_value(schedule("original", "direct")).unwrap()],
        suppressed_at: Some(123_456),
    }
}

fn cfg() -> RotationConfig {
    RotationConfig {
        enabled: true,
        interval_minutes: 17,
        order: RotationOrder::Random,
        profile_ids: ids(),
        current_index: 2,
        next_rotation_at: Some(987_654),
    }
}

#[test]
fn electron_modes_import_as_disabled_and_keep_overnight_windows() {
    let mut hard = schedule("s1", "hard");
    hard["days"] = json!([6, 1, 0, 1]);
    hard["startTime"] = json!("23:45");
    hard["endTime"] = json!("9:5");
    let mut soft = schedule("s2", "soft");
    soft["profileId"] = json!("old-unused");
    let mut direct = schedule("s3", "direct");
    direct["endTime"] = direct["startTime"].clone();
    let (doc, skipped) = schedules(&original(), &[hard, soft, direct], false, &ids()).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(doc.suppressed_at, None);
    let rows = doc.schedules;
    assert!(rows.iter().all(|s| !s.enabled));
    assert_eq!(rows[0].days, [0, 1, 6]);
    assert_eq!(rows[0].start_time.to_string(), "23:45");
    assert_eq!(rows[0].end_time.to_string(), "09:05");
    assert_eq!(
        (rows[0].capture, rows[0].upstream),
        (Capture::Tun, Upstream::LocalProxy)
    );
    assert_eq!(
        (rows[1].capture, rows[1].upstream),
        (Capture::Proxy, Upstream::LocalProxy)
    );
    assert!(rows[1].profile_id.is_empty());
    assert_eq!(
        (rows[2].capture, rows[2].upstream),
        (Capture::Tun, Upstream::Server)
    );
    assert_eq!(rows[2].profile_id, "p1");
}

#[test]
fn rust_round_trip_keeps_fourth_pair_without_arming_either_reader() {
    let mut before = original();
    before.schedules[0].capture = Capture::Proxy;
    let live = cfg();
    let (rows, config) = export(&before, &live, true, &ids());
    assert_eq!(rows[0]["mode"], "soft");
    assert_eq!(rows[0]["capture"], "proxy");
    assert_eq!(rows[0]["upstream"], "server");
    assert_eq!(rows[0]["enabled"], false);
    assert_eq!(config["enabled"], false);
    assert!(config["nextRotationAt"].is_null());
    let file = json!({"version":"2.0","schedules":rows,"rotation":config});
    let bytes = vpnte_core::transfer::encode(&file).unwrap();
    let parsed = vpnte_core::transfer::parse(&bytes).unwrap();
    let (mut copy, count) = schedules(
        &Schedules::default(),
        parsed["schedules"].as_array().unwrap(),
        false,
        &ids(),
    )
    .unwrap();
    assert_eq!(count, 0);
    assert_eq!(copy.suppressed_at, None);
    assert!(!copy.schedules[0].enabled);
    assert!(before.schedules[0].enabled);
    copy.schedules[0].enabled = true;
    assert_eq!(copy.schedules, before.schedules);
    let (rot, count) = rotation(
        &RotationConfig::default(),
        &parsed["rotation"],
        &ids(),
        false,
    )
    .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        rot,
        RotationConfig {
            enabled: false,
            next_rotation_at: None,
            ..live.clone()
        }
    );
    assert!(live.enabled);
    assert_eq!(live.next_rotation_at, Some(987_654));
}

#[test]
fn redaction_hides_names_ids_and_timers_and_cannot_replace_local_data() {
    let before = original();
    let live = cfg();
    let (rows, config) = export(&before, &live, false, &ids());
    let whole = json!({"schedules":rows,"rotation":config}).to_string();
    for secret in [
        "original", "p1", "p2", "p3", "09:00", "17:00", "123456", "987654",
    ] {
        assert!(!whole.contains(secret), "redaction missed {secret}");
    }
    assert_eq!(rows[0]["redacted"], true);
    assert_eq!(config["redacted"], true);
    let items = rows.as_array().unwrap();
    assert_eq!(
        schedules(&before, items, true, &ids()).unwrap(),
        (before.clone(), 1)
    );
    assert!(schedules(&before, items, false, &ids()).is_err());
    assert_eq!(rotation(&live, &config, &ids(), false).unwrap(), (live, 1));
}

#[test]
fn full_export_does_not_reference_omitted_profiles() {
    let before = original();
    let live = cfg();
    let allowed = vec!["p2".to_owned(), "p3".to_owned()];
    let (rows, config) = export(&before, &live, true, &allowed);
    assert_eq!(rows[0]["redacted"], true);
    assert!(!rows.to_string().contains("original"));
    assert_eq!(config["profileIds"], json!(allowed));
    assert_eq!(config["currentIndex"], 1);
    assert_eq!(config["partial"], true);
    assert!(rotation(&live, &config, &allowed, false).is_err());
    let (next, count) = rotation(&RotationConfig::default(), &config, &allowed, true).unwrap();
    assert_eq!(count, 1);
    assert_eq!(next.profile_ids, allowed);
    assert_eq!(next.current_index, 1);
    let (_, none) = export(&before, &live, true, &[]);
    assert_eq!(none["redacted"], true);
    assert_eq!(rotation(&live, &none, &[], false).unwrap(), (live, 1));
}

#[test]
fn merge_keeps_running_schedule_and_suppression_and_updates_idle_rows_in_place() {
    let mut before = original();
    let mut idle = before.schedules[0].clone();
    idle.enabled = false;
    idle.id = "idle".into();
    before.schedules.push(idle);
    let mut change = schedule("original", "direct");
    change["profileId"] = json!("p2");
    let incoming = vec![
        change,
        schedule("idle", "soft"),
        schedule("extra", "hard"),
        schedule("extra", "direct"),
    ];
    let (next, skipped) = schedules(&before, &incoming, true, &ids()).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(next.suppressed_at, before.suppressed_at);
    assert_eq!(next.schedules[0], before.schedules[0]);
    assert_eq!(next.schedules.len(), 3);
    assert_eq!(next.schedules[1].name, "Schedule idle");
    assert_eq!(next.schedules[1].capture, Capture::Proxy);
    assert_eq!(next.schedules[2].upstream, Upstream::Server);
    assert!(next.schedules[1..].iter().all(|s| !s.enabled));
    assert_eq!(schedules(&next, &incoming, true, &ids()).unwrap().0, next);
}

#[test]
fn invalid_schedule_replace_is_not_a_destructive_empty_list() {
    let before = original();
    let ok = schedule("valid", "hard");
    for (key, bad) in [
        ("name", json!(" ")),
        ("name", json!("я".repeat(201))),
        ("id", json!("..")),
        ("id", json!("../../sample")),
        ("id", json!("redacted")),
        ("id", json!("x".repeat(129))),
        ("enabled", json!("true")),
        ("mode", json!("not-a-mode")),
        ("mode", Value::Null),
        ("startTime", json!("12:00tail")),
        ("endTime", json!("25:00")),
        ("days", json!([1, 7])),
        ("days", json!([2.4])),
        ("profileId", json!("missing")),
        ("capture", json!("proxy")),
        ("upstream", Value::Null),
    ] {
        let mut row = schedule("bad", "direct");
        row[key] = bad;
        let rows = [ok.clone(), row];
        let e = schedules(&before, &rows, false, &ids()).unwrap_err();
        assert_eq!(e.user_msg().key, "core.transfer.format");
        let (merged, count) = schedules(&before, &rows, true, &ids()).unwrap();
        assert_eq!(count, 1, "{key}");
        assert_eq!(merged.schedules.len(), 2);
        assert_eq!(merged.schedules[0], before.schedules[0]);
    }
    assert!(schedules(&before, &[ok.clone(), ok], false, &ids()).is_err());
    assert_eq!(
        schedules(&before, &[], false, &ids()).unwrap(),
        (Schedules::default(), 0)
    );
}

#[test]
fn contradictory_schedule_modes_and_injected_startup_fields_cannot_take_effect() {
    let mut row = schedule("s", "direct");
    row["capture"] = json!("proxy");
    row["upstream"] = json!("server");
    assert!(schedules(&original(), &[row.clone()], false, &ids()).is_err());
    row["mode"] = json!("soft");
    row["proxyPath"] = json!("C:\\untrusted\\app");
    row["autostart"] = json!(true);
    row["command"] = json!("not-imported");
    let (next, skipped) = schedules(&original(), &[row], false, &ids()).unwrap();
    assert_eq!(skipped, 0);
    assert!(!next.schedules[0].enabled);
    let doc = serde_json::to_string(&next).unwrap();
    for field in ["untrusted", "command", "autostart"] {
        assert!(!doc.contains(field));
    }
}

#[test]
fn invalid_electron_rotation_payloads_are_not_defaulted_to_empty() {
    let prev = cfg();
    let good = serde_json::to_value(&prev).unwrap();
    for (key, bad) in [
        ("enabled", json!("false")),
        ("intervalMinutes", json!("30")),
        ("order", json!("other")),
        ("profileIds", Value::Null),
        ("profileIds", json!([1])),
        ("currentIndex", json!(-1)),
        ("currentIndex", json!(0.5)),
        ("nextRotationAt", json!("tomorrow")),
        ("nextRotationAt", json!(-1)),
    ] {
        let mut row = good.clone();
        row[key] = bad;
        for merge in [true, false] {
            assert!(rotation(&prev, &row, &ids(), merge).is_err(), "{key}");
        }
        row.as_object_mut().unwrap().remove(key);
        assert!(rotation(&prev, &row, &ids(), false).is_err(), "{key}");
    }
    assert!(rotation(&prev, &json!({}), &ids(), false).is_err());
}

#[test]
fn rotation_merge_will_not_retarget_an_enabled_timer() {
    let live = cfg();
    let other = json!({"enabled":true,"intervalMinutes":20,"order":"sequential",
        "profileIds":["p2","p3"],"currentIndex":1,"nextRotationAt":1111});
    let (same, count) = rotation(&live, &other, &ids(), true).unwrap();
    assert_eq!(count, 1);
    assert_eq!(same, live);
    let (next, count) = rotation(&live, &other, &ids(), false).unwrap();
    assert_eq!(count, 0);
    assert!(!next.enabled);
    assert_eq!(next.profile_ids, ["p2", "p3"]);
    assert_eq!(next.next_rotation_at, None);
    assert_eq!(next.order, RotationOrder::Sequential);
    assert_eq!(next.interval_minutes, 20);
}

#[test]
fn rotation_filters_deduplicates_and_preserves_cursor_by_id() {
    let mut before = cfg();
    before.enabled = false;
    let mut row = serde_json::to_value(&before).unwrap();
    row["profileIds"] = json!(["gone", "p2", "p2", "p3", "p1"]);
    row["currentIndex"] = json!(3);
    row["intervalMinutes"] = json!(5.5);
    assert!(rotation(&before, &row, &ids(), false).is_err());
    let (next, skipped) = rotation(&before, &row, &ids(), true).unwrap();
    assert_eq!(skipped, 2);
    assert_eq!(next.profile_ids, ["p2", "p3", "p1"]);
    assert_eq!(next.current_index, 1);
    assert_eq!(next.interval_minutes, 6);
    assert!(!next.enabled);
    assert_eq!(next.next_rotation_at, None);
    row["profileIds"] = json!(["gone"]);
    assert_eq!(
        rotation(&before, &row, &ids(), true).unwrap(),
        (before.clone(), 1)
    );
    row["profileIds"] = json!([]);
    row["currentIndex"] = json!(0);
    row["intervalMinutes"] = json!(10000);
    let (empty, _) = rotation(&before, &row, &ids(), false).unwrap();
    assert!(empty.profile_ids.is_empty());
    assert_eq!(empty.interval_minutes, 1440);
    assert_eq!(empty.current_index, 0);
}

#[test]
fn redacted_ordinals_do_not_clash_with_real_ids_or_leak_them_in_inventory() {
    let mut doc = original();
    doc.schedules[0].id = "schedule-2".into();
    let mut hidden = doc.schedules[0].clone();
    hidden.id = "private-row".into();
    hidden.profile_id = "omitted".into();
    doc.schedules.push(hidden);
    let (full, _) = export(&doc, &cfg(), true, &ids());
    assert_eq!(full[0]["id"], "schedule-2");
    assert_ne!(full[0]["id"], full[1]["id"]);
    assert_eq!(full[1]["redacted"], true);
    let (inventory, _) = export(&doc, &cfg(), false, &ids());
    assert_eq!(inventory[0]["id"], "schedule-1");
    assert_eq!(inventory[1]["id"], "schedule-2");
    assert!(!inventory.to_string().contains("private-row"));
}

#[test]
fn masked_or_invalid_references_cannot_be_restored_even_if_listed() {
    for id in ["REDACTED-token", "a/red", ".", "..", "profile:ref", ""] {
        let listed = vec![id.to_owned()];
        let mut row = schedule("s", "direct");
        row["profileId"] = json!(id);
        let (after, skipped) = schedules(&original(), &[row], true, &listed).unwrap();
        assert_eq!(after, original());
        assert_eq!(skipped, 1);
        let mut rot = serde_json::to_value(cfg()).unwrap();
        rot["profileIds"] = json!(listed);
        assert!(rotation(&cfg(), &rot, &listed, false).is_err());
    }
}
