use serde_json::{Value, json};
use vpnte_engine::xray_config::ProxyGraph;
use vpnte_profiles::xray_native::CompiledGraph;

use super::{go_duration, settle_of};

fn graph(entry: Value, burst: Option<Value>) -> ProxyGraph {
    ProxyGraph::Native(Box::new(CompiledGraph {
        outbounds: Vec::new(),
        rules: Vec::new(),
        balancers: Vec::new(),
        entry,
        observatory: None,
        burst_observatory: burst,
        policy: None,
    }))
}

/// Go durations as provider configs write them.
#[test]
fn go_durations_parse() {
    let cases = [
        ("5s", Some(5_000)),
        ("1m30s", Some(90_000)),
        ("2s500ms", Some(2_500)),
        ("500ms", Some(500)),
        ("2.5s", Some(2_500)),
        ("", None),
        ("0s", None),
        ("10", None),
        ("5x", None),
    ];
    for (text, want) in cases {
        let got = go_duration(text).map(|d| u64::try_from(d.as_millis()).unwrap());
        assert_eq!(got, want, "{text}");
    }
}

#[test]
fn an_overflowing_provider_timeout_uses_the_default_settle_window() {
    let timeout = "10000000000000000000s10000000000000000000s";
    assert_eq!(go_duration(timeout), None);
    let entry = json!({"balancerTag": "vpnte-balancer:b"});
    let burst = json!({"pingConfig": {"timeout": timeout}});
    let default = settle_of(&graph(entry.clone(), None));
    assert_eq!(settle_of(&graph(entry, Some(burst))), default);
}

/// Lab live-7 F1: a balanced entry settles after the observatory's ping timeout (Xray's 5 s
/// by default, capped at 10 s) plus a margin; a plain outbound entry never waits.
#[test]
fn a_balanced_graph_settles_after_its_ping_timeout() {
    let balanced = json!({"balancerTag": "vpnte-balancer:b"});
    let burst = |t: &str| Some(json!({"pingConfig": {"timeout": t}}));
    let ms = |g: &ProxyGraph| settle_of(g).map(|d| d.as_millis());
    assert_eq!(ms(&graph(balanced.clone(), None)), Some(5_500));
    assert_eq!(ms(&graph(balanced.clone(), burst("8s"))), Some(8_500));
    assert_eq!(ms(&graph(balanced.clone(), burst("1m"))), Some(10_500));
    let plain = graph(json!({"outboundTag": "proxy"}), burst("8s"));
    assert_eq!(settle_of(&plain), None);
    let translated = ProxyGraph::Translated(json!({"tag": "proxy"}));
    assert_eq!(settle_of(&translated), None);
}
