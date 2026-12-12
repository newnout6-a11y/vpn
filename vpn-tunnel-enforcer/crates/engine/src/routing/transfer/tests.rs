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
