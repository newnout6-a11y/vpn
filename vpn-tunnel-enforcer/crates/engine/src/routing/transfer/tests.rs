use super::*;
use vpnte_core::transfer::{encode, parse};

fn selected(v: &Value) -> Selection<'_> {
    Selection {
        dns: v.get("dns").and_then(Value::as_array).map(Vec::as_slice),
        active_dns: v.get("activeDnsProfileId"),
        split: v
            .get("splitTunnel")
            .and_then(Value::as_array)
            .map(Vec::as_slice),
        domains: v
            .get("domainRouting")
            .and_then(Value::as_array)
            .map(Vec::as_slice),
    }
}

fn legacy() -> Value {
    json!({
        "version":"2.0",
        "splitTunnel":[{"id":"app1","kind":"app","path":r"C:\Program Files\Fixture\example.exe","name":"Fixture","rule":"vpn"},
            {"id":"process2","kind":"process","path":"private-example.exe","name":"Test","rule":"none"}],
        "dns":[{"id":"home","name":"Synthetic","primary":"https://resolver.example/dns-query","secondary":"192.0.2.2"}],
        "activeDnsProfileId":"home",
        "domainRouting":[{"id":"d1","pattern":"private.example","action":"vpn","priority":"2"},
            {"id":"d2","pattern":"*.example.test","action":"block","priority":1}]
    })
}

#[test]
fn exact_v2_envelope_round_trip_and_repeat_merge_preserve_order() {
    let old = legacy();
    let (mut doc, n) = plan(&RulesDoc::default(), selected(&old), false).unwrap();
    assert_eq!(n, 0);
    assert_eq!(doc.domain_rules[0].pattern.to_string(), "*.example.test");
    assert_eq!(doc.active_dns().unwrap().id, "home");
    assert_eq!(doc.split_tunnel.apps[0].rule, AppRule::Vpn);
    assert_eq!(plan(&doc, selected(&old), true).unwrap(), (doc.clone(), 0));
    let bare = doc.clone();
    doc.extra.insert("never".into(), json!("do-not-export"));
    doc.rule_hits.insert(doc.domain_rules[0].id, 987654321);
    doc.split_tunnel.removed_paths.insert("old-path".into());
    let mut exported = export(&doc, true);
    exported["version"] = json!("2.0");
    let actual = parse(&encode(&exported).unwrap()).unwrap();
    assert_eq!(
        plan(&RulesDoc::default(), selected(&actual), false).unwrap(),
        (bare, 0)
    );
    assert_eq!(export(&doc, false), json!({}));
    for hidden in ["do-not-export", "987654321", "old-path"] {
        assert!(!actual.to_string().contains(hidden));
    }
}

#[test]
fn selected_dns_only_handles_null_missing_unknown_and_builtin_without_phantom_selection() {
    let (doc, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    for (incoming, expected, skipped) in [
        (json!({"activeDnsProfileId":null}), Some("home"), 0),
        (json!({"dns":[]}), Some("home"), 0),
        (
            json!({"dns":[],"activeDnsProfileId":"missing"}),
            Some("home"),
            1,
        ),
        (
            json!({"dns":[],"activeDnsProfileId":"builtin-quad9"}),
            Some("builtin-quad9"),
            0,
        ),
        (json!({"dns":[],"activeDnsProfileId":null}), None, 0),
    ] {
        let (next, n) = plan(&doc, selected(&incoming), true).unwrap();
        assert_eq!(n, skipped);
        assert_eq!(next.dns.active_id.as_deref(), expected);
        assert_eq!(next.domain_rules, doc.domain_rules);
        assert_eq!(next.split_tunnel, doc.split_tunnel);
    }
    let incoming = json!({"dns":[],"activeDnsProfileId":"missing"});
    let (cleared, skipped) = plan(&doc, selected(&incoming), false).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(cleared.dns.active_id, None);
    assert!(cleared.dns.custom.is_empty());
}

#[test]
fn split_replace_updates_tombstones_but_preserves_nonselected_sets() {
    let (doc, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    let (cleared, _) = plan(&doc, selected(&json!({"splitTunnel":[]})), false).unwrap();
    assert_eq!(cleared.dns, doc.dns);
    assert_eq!(cleared.domain_rules, doc.domain_rules);
    assert!(cleared.split_tunnel.apps.is_empty());
    assert!(
        cleared
            .split_tunnel
            .removed_paths
            .contains(r"c:\program files\fixture\example.exe")
    );
    assert_eq!(plan(&cleared, selected(&legacy()), true).unwrap(), (doc, 0));
}

#[test]
fn invalid_data_never_replaces_a_live_list_or_turns_into_a_remote_path() {
    let (doc, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    for bad in [
        json!({"splitTunnel":[{"id":"x","path":r"\\test.invalid\share\probe.exe"}]}),
        json!({"splitTunnel":[{"id":"x","path":r"C:\safe\app.exe:ads"}]}),
        json!({"splitTunnel":[{"id":"x","path":r"C:\safe\app.exe","kind":"process"}]}),
        json!({"splitTunnel":[{"id":"x","path":"new.exe","kind":"process","rule":"unknown"}]}),
        json!({"domainRouting":[{"id":"x","action":"block","pattern":"REDACTED"}]}),
        json!({"dns":[{"id":"builtin-home","name":"Builtin","primary":"192.0.2.2"}]}),
        json!({"dns":[{"id":"other","name":"New","primary":"192.0.2.2","secondary":"unknown"}]}),
    ] {
        assert!(plan(&doc, selected(&bad), false).is_err());
        assert_eq!(plan(&doc, selected(&bad), true).unwrap(), (doc.clone(), 1));
    }
}

#[test]
fn merge_collision_reuses_id_not_counters_and_does_not_duplicate_a_target() {
    let (mut doc, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    let first = doc.domain_rules[0].id;
    let second = doc.domain_rules[1].id;
    doc.rule_hits.insert(first, 2);
    doc.rule_hits.insert(second, 9);
    let update = json!({"domainRouting":[
        {"id":"d2","pattern":"new.example","action":"block"},
        {"id":"new","pattern":"NEW.EXAMPLE.","action":"vpn"},
        {"id":"d2","pattern":"also.example","action":"vpn"}
    ]});
    let (next, n) = plan(&doc, selected(&update), true).unwrap();
    assert_eq!(n, 2);
    assert_eq!(next.domain_rules.len(), 2);
    assert_eq!(next.domain_rules[0].pattern.to_string(), "new.example");
    assert_eq!(next.domain_rules[0].id, first);
    assert_eq!(next.hit_count(first), 0);
    assert_eq!(next.hit_count(second), 9);
}

#[test]
fn application_changes_with_reused_ids_do_not_move_counters_to_another_pattern() {
    let (mut doc, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    let update = json!({"domainRouting":[
        {"id":"d1","pattern":"private.example","action":"block"}
    ]});
    let second = doc.domain_rules[1].id;
    doc.rule_hits.insert(second, 10);
    let (next, n) = plan(&doc, selected(&update), true).unwrap();
    assert_eq!(n, 0);
    assert_eq!(next.domain_rules[1].action, DomainAction::Block);
    assert_eq!(next.hit_count(second), 10);
}

// Exact v2 shape from Electron configManager.ts:202-207,570-582 (0ad3c4f).
// These four addresses are fixture strings only. No resolver is contacted.
fn electron_catalogue() -> Value {
    json!({"version":"2.0","dns":[
        {"id":"builtin-cloudflare","name":"Cloudflare","primary":"1.1.1.1","secondary":"1.0.0.1","type":"plain","isBuiltin":true},
        {"id":"builtin-google","name":"Google","primary":"8.8.8.8","secondary":"8.8.4.4","type":"plain","isBuiltin":true},
        {"id":"builtin-quad9","name":"Quad9","primary":"9.9.9.9","secondary":"149.112.112.112","type":"plain","isBuiltin":true},
        {"id":"builtin-adguard","name":"AdGuard","primary":"94.140.14.14","secondary":"94.140.15.15","type":"plain","isBuiltin":true}
    ], "activeDnsProfileId":"builtin-quad9"})
}

fn custom_pair() -> Value {
    json!({"id":"mixed","name":"Two protocols","primary":"https://resolver.example/dns-query",
           "secondary":"tls://second.example:8853","type":"doh","isBuiltin":false,
           "primaryType":"doh","secondaryType":"dot"})
}

#[test]
fn electron_dns_catalogue_and_mixed_resolvers_survive_replace_and_merge() {
    let mut old = electron_catalogue();
    old["dns"].as_array_mut().unwrap().push(custom_pair());
    let (local, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    for merge in [false, true] {
        for id in ["builtin-quad9", "mixed"] {
            old["activeDnsProfileId"] = json!(id);
            let actual = parse(&encode(&old).unwrap()).unwrap();
            let (doc, n) = plan(&local, selected(&actual), merge).unwrap();
            assert_eq!(n, 0);
            assert_eq!(doc.active_dns().unwrap().id, id);
            assert_eq!(doc.dns.custom.len(), if merge { 2 } else { 1 });
            assert!(!doc.dns.custom.iter().any(DnsProfile::is_builtin));
            let mixed = doc.dns.custom.last().unwrap();
            assert!(matches!(mixed.primary, DnsAddr::Doh { .. }));
            assert!(matches!(mixed.secondary, Some(DnsAddr::Dot { .. })));
            assert_eq!(
                plan(&doc, selected(&actual), merge).unwrap(),
                (doc.clone(), 0)
            );
            let on_disk = serde_json::to_vec(&doc).unwrap();
            let reloaded: RulesDoc = serde_json::from_slice(&on_disk).unwrap();
            assert_eq!(reloaded.dns, doc.dns);
            assert_eq!(
                export(&reloaded, true)["dns"].as_array().unwrap().last(),
                Some(&custom_pair())
            );
        }
    }
}

#[test]
fn full_v2_dns_export_includes_selectable_presets_and_per_address_types() {
    let fixtures = electron_catalogue();
    let mut doc = RulesDoc::default();
    for preset in fixtures["dns"].as_array().unwrap() {
        doc.select_dns(preset["id"].as_str()).unwrap();
        let mut wire = export(&doc, true);
        wire["version"] = json!("2.0");
        let wire = parse(&encode(&wire).unwrap()).unwrap();
        // Electron's Replace keeps a selected id only if it appears in
        // the list, then discards isBuiltin entries before writing.
        assert_eq!(wire["dns"], fixtures["dns"]);
        assert_eq!(wire["activeDnsProfileId"], preset["id"]);
        assert_eq!(
            plan(&RulesDoc::default(), selected(&wire), false).unwrap(),
            (doc.clone(), 0)
        );
    }
    // The previous Rust v2 writer only emitted custom rows, no type metadata.
    let old_rust = json!({"dns":[
        {"id":"one","name":"One","primary":"tls://resolver.example"},
        {"id":"two","name":"Two","primary":"192.0.2.3","secondary":"https://resolver.example"}
    ],"activeDnsProfileId":"one"});
    let (doc, n) = plan(&doc, selected(&old_rust), false).unwrap();
    assert_eq!(n, 0);
    let wire = export(&doc, true);
    assert_eq!(
        wire["dns"][4],
        json!({"id":"one","name":"One","primary":"tls://resolver.example",
        "type":"dot","primaryType":"dot","secondary":"","isBuiltin":false})
    );
    assert_eq!(wire["dns"][5]["type"], "plain");
    assert_eq!(wire["dns"][5]["secondaryType"], "doh");
    assert_eq!(
        plan(&RulesDoc::default(), selected(&wire), false).unwrap(),
        (doc.clone(), 0)
    );
    assert_eq!(export(&doc, false), json!({}));
}

#[test]
fn only_dns_presets_preserve_custom_rows_but_explicit_empty_replace_clears() {
    let (local, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    let mut input = electron_catalogue();
    let mut duplicate = input["dns"][0].clone();
    duplicate["name"] = json!("A localized label");
    input["dns"].as_array_mut().unwrap().push(duplicate);
    for merge in [false, true] {
        for id in [Some("builtin-cloudflare"), None] {
            input["activeDnsProfileId"] = json!(id);
            let (after, n) = plan(&local, selected(&input), merge).unwrap();
            assert_eq!(n, 0);
            assert_eq!(after.dns.custom, local.dns.custom);
            assert_eq!(after.dns.active_id.as_deref(), id);
            assert_eq!(after.dns_profiles().len(), 5);
        }
    }
    input.as_object_mut().unwrap().remove("activeDnsProfileId");
    assert_eq!(
        plan(&local, selected(&input), false).unwrap(),
        (local.clone(), 0)
    );
    let empty = json!({"dns":[]});
    let (cleared, n) = plan(&local, selected(&empty), false).unwrap();
    assert_eq!(n, 0);
    assert!(cleared.dns.custom.is_empty());
    assert!(cleared.active_dns().is_none());
    assert_eq!(plan(&local, selected(&empty), true).unwrap(), (local, 0));
}

#[test]
fn inconsistent_preset_or_hint_cannot_retarget_the_active_dns_profile() {
    let (local, _) = plan(&RulesDoc::default(), selected(&legacy()), false).unwrap();
    for (field, wrong) in [
        ("id", json!("builtin-unrecognized")),
        ("id", json!("builtin-google")),
        ("id", json!("custom")),
        ("primary", json!("192.0.2.1")),
        ("secondary", json!("192.0.2.2")),
        ("secondary", Value::Null),
        ("type", json!("doh")),
        ("primaryType", json!("dot")),
        ("secondaryType", json!("doh")),
        ("isBuiltin", json!(false)),
        ("isBuiltin", json!("true")),
    ] {
        let mut input = electron_catalogue();
        input["dns"][0][field] = wrong;
        input["activeDnsProfileId"] = input["dns"][0]["id"].clone();
        assert!(plan(&local, selected(&input), false).is_err(), "{field}");
        assert_eq!(
            plan(&local, selected(&input), true).unwrap(),
            (local.clone(), 1),
            "{field}"
        );
    }
    for (field, wrong) in [
        ("type", json!("plain")),
        ("primaryType", json!("dot")),
        ("secondaryType", json!("doh")),
        ("isBuiltin", json!(true)),
    ] {
        let mut custom = custom_pair();
        custom[field] = wrong;
        let input = json!({"dns":[custom],"activeDnsProfileId":"mixed"});
        assert!(plan(&local, selected(&input), false).is_err(), "{field}");
        assert_eq!(
            plan(&local, selected(&input), true).unwrap(),
            (local.clone(), 1),
            "{field}"
        );
    }
}

#[test]
fn legacy_custom_profile_keeps_both_valid_addresses_through_selection_and_v2() {
    let old_store = json!({"customProfiles":[custom_pair()], "activeProfileId":"mixed"});
    let (mut doc, warnings) = RulesDoc::from_legacy(None, Some(&old_store), None);
    assert!(warnings.is_empty());
    let original = doc.active_dns().unwrap();
    assert_eq!(
        original.primary.to_string(),
        "https://resolver.example/dns-query"
    );
    assert_eq!(
        original.secondary.as_ref().unwrap().to_string(),
        "tls://second.example:8853"
    );
    doc.select_dns(Some("builtin-google")).unwrap();
    doc.select_dns(Some("mixed")).unwrap();
    let mut wire = export(&doc, true);
    wire["version"] = json!("2.0");
    let stored = parse(&encode(&wire).unwrap()).unwrap();
    assert_eq!(
        stored["dns"].as_array().unwrap().last(),
        Some(&custom_pair())
    );
    let (again, skipped) = plan(&RulesDoc::default(), selected(&stored), false).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(again.active_dns().unwrap(), original);
}
