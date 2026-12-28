use super::*;

fn with_self_test() -> StatusWire {
    StatusWire {
        self_test: Some(SelfTestResult::cancelled(KillSwitchLevel::Standard)),
        ..StatusWire::default()
    }
}

/// p-svc-recheck: every status carries the self-test and reads it back. A version-1 client,
/// which would refuse the field, is refused at `Hello` (this build speaks 2 and 3 only).
#[test]
fn every_status_carries_the_self_test() {
    let status = with_self_test();
    let json = serde_json::to_string(&status).expect("json");
    assert!(json.contains("\"selfTest\""), "{json}");
    let back: StatusWire = serde_json::from_str(&json).expect("reads back");
    assert_eq!(back, status);
    assert_eq!(crate::proto::negotiate(1, crate::proto::PROTOCOL), None);
}

/// psmart-b2: the report of the lists goes to a client of protocol 4 only; a version-3
/// client, whose structs refuse unknown fields, gets the status without it.
#[test]
fn the_lists_report_speaks_the_negotiated_version() {
    let report = RuleSetsWire {
        source: RuleSetSource::Kept,
        digest: Some("ab12".into()),
        refused: Some(Msg::new("engine.routing.ruleSets.fault.storage")),
    };
    let status = StatusWire {
        rule_sets: Some(report),
        ..StatusWire::default()
    };
    let json = serde_json::to_string(&status.clone().speak(4)).expect("json");
    assert!(json.contains("\"ruleSets\""), "{json}");
    let back: StatusWire = serde_json::from_str(&json).expect("reads");
    assert_eq!(back, status);
    let old = serde_json::to_string(&status.speak(3)).expect("json");
    assert!(!old.contains("ruleSets"), "{old}");
}

/// A version-1 service's status (no field) reads as "no self-test" in this build.
#[test]
fn a_status_without_the_field_reads() {
    let json = serde_json::to_string(&StatusWire::default()).expect("json");
    assert!(!json.contains("selfTest"));
    let back: StatusWire = serde_json::from_str(&json).expect("reads");
    assert_eq!(back.self_test, None);
}

/// p-wire5: the run's scope (live2-a3) and proven exit (lab L10-7) ride the status from
/// protocol 5, each on its own; a version-4 peer's frame (no field) reads as "not
/// reported", and a version-4 client gets the status without them.
#[test]
fn the_run_facts_speak_protocol_5_only() {
    let exit: std::net::IpAddr = "198.51.100.42".parse().expect("ip");
    let scoped = StatusWire {
        listed_only: Some(true),
        ..StatusWire::default()
    };
    let proven = StatusWire {
        proven_exit: Some(exit),
        ..StatusWire::default()
    };
    for (status, field) in [(scoped, "listedOnly"), (proven, "provenExit")] {
        let json = serde_json::to_string(&status.clone().speak(RUN_FACTS_PROTOCOL)).expect("json");
        assert!(json.contains(field), "{json}");
        let back: StatusWire = serde_json::from_str(&json).expect("reads");
        assert_eq!(back, status);
        let old = serde_json::to_string(&status.speak(RUN_FACTS_PROTOCOL - 1)).expect("json");
        assert!(!old.contains(field), "{old}");
    }
    let old: StatusWire =
        serde_json::from_str(r#"{"running":true,"startedAt":1000}"#).expect("a v4 status");
    assert_eq!((old.listed_only, old.proven_exit), (None, None));
}

#[test]
fn rule_proof_is_private_opt_in_and_bound_to_a_live_owner() {
    let proof = vpnte_tunnel::api::RuleSetProof([42; 32]);
    let mut status = endpoint_fixture();
    status.domain_rules = Some(proof);
    let mut old = status.clone();
    old.restrict_rule_proof(false);
    assert!(
        serde_json::to_value(&old)
            .unwrap()
            .get("domainRules")
            .is_none()
    );
    assert_eq!(
        status.clone().speak(RUN_FACTS_PROTOCOL - 1).domain_rules,
        None
    );
    status.restrict_rule_proof(true);
    assert_eq!(status.domain_rules, Some(proof));
    let text = serde_json::to_string(&status).unwrap();
    let back: StatusWire = serde_json::from_str(&text).unwrap();
    let local = TunStatus::from(back);
    assert_eq!(local.domain_rules, Some(proof));
    assert!(
        serde_json::to_value(&local)
            .unwrap()
            .get("domainRules")
            .is_none()
    );
    assert!(!format!("{local:?}").contains("42, 42, 42"));
    let mut idle = status.clone();
    idle.running = false;
    idle.restrict_rule_proof(true);
    assert_eq!(idle.domain_rules, None);
    let mut disconnected = status.clone();
    disconnected.session = None;
    disconnected.restrict_rule_proof(true);
    assert_eq!(disconnected.domain_rules, None);
    status.restrict_to_owner(false);
    status.restrict_rule_proof(true);
    assert_eq!(status.domain_rules, None);
}

#[test]
fn session_endpoints_are_not_serialized_for_a_non_owner() {
    let mut status = endpoint_fixture();
    status.restrict_to_owner(false);
    // Existing machine-wide status and negotiated wire format stay intact.
    let json = serde_json::to_value(&status).expect("status");
    assert_eq!(json["running"], true);
    assert!(json["session"].is_null());
    assert!(json.get("provenExit").is_none());
    assert!(!json.to_string().contains("fixture-value"));
}

#[test]
fn same_owner_keeps_the_complete_session_status() {
    let original = endpoint_fixture();
    let mut projected = original.clone();
    projected.restrict_to_owner(true);
    assert_eq!(projected, original);
}

fn endpoint_fixture() -> StatusWire {
    let endpoint = EndpointWire {
        port: 1,
        user: "fixture-value".into(),
        pass: "fixture-value".into(),
    };
    StatusWire {
        running: true,
        proxy_addr: Some("fixture-value".into()),
        profile_name: Some("fixture-value".into()),
        session: Some(SessionWire {
            clash_port: 2,
            clash_secret: "fixture-value".into(),
            direct: endpoint.clone(),
            probe: Some(endpoint),
            tun_luid: None,
            tun_alias: None,
            logs: Vec::new(),
        }),
        proven_exit: Some("198.51.100.42".parse().expect("documentation address")),
        ..StatusWire::default()
    }
}

/// The run facts go from the runtime's status to the wire and back unchanged.
#[test]
fn the_run_facts_cross_the_conversions() {
    let status = TunStatus {
        running: true,
        listed_only: Some(false),
        proven_exit: Some("203.0.113.43".parse().expect("ip")),
        ..TunStatus::default()
    };
    let back = TunStatus::from(StatusWire::from(&status));
    assert_eq!(
        (back.listed_only, back.proven_exit),
        (status.listed_only, status.proven_exit)
    );
}

fn stepped() -> TunStatus {
    use vpnte_tunnel::api::{OpEnd, OpKind, OpOutcome, OpSteps, Step, StepKind, StepState};
    let step = Step {
        kind: StepKind::Proof,
        state: StepState::Failed,
        started_at: 1_700_000_000_100,
        ms: Some(15_000),
        until: None,
        note: None,
        reason: Some(Msg::new("tunnel.runtime.exitSilent")),
    };
    let end = OpEnd {
        outcome: OpOutcome::Failed,
        ms: 15_400,
        reason: None,
    };
    TunStatus {
        steps: Some(OpSteps {
            kind: OpKind::Connect,
            seq: 7,
            started_at: 1_700_000_000_000,
            steps: vec![step],
            end: Some(end),
        }),
        ..TunStatus::default()
    }
}

/// p-connect-live: a status with steps crosses the wire and back to the runtime's type
/// unchanged; an older service's status (no field) reads as "no steps"; a client that did
/// not ask gets the status without the key, which an older app's refusing struct reads.
#[test]
fn the_steps_round_trip_and_old_statuses_read_both_ways() {
    let status = stepped();
    let wire = StatusWire::from(&status);
    let json = serde_json::to_string(&wire).expect("json");
    assert!(json.contains(r#""steps""#), "{json}");
    let back: StatusWire = serde_json::from_str(&json).expect("reads");
    assert_eq!(back, wire);
    assert_eq!(TunStatus::from(back).steps, status.steps);
    let old: StatusWire =
        serde_json::from_str(r#"{"running":true,"startedAt":1000}"#).expect("an old status");
    assert_eq!(old.steps, None);
    assert_eq!(TunStatus::from(old).steps, None);
    let unasked = serde_json::to_string(&wire.without_steps()).expect("json");
    assert!(!unasked.contains("steps"), "{unasked}");
}

/// A newer service's status and steps never break this app: unknown fields and unknown
/// kinds read as what this build knows.
#[test]
fn a_newer_services_status_still_reads() {
    use vpnte_tunnel::api::{StepKind, StepNote};
    let json = r#"{"running":false,"fromTheFuture":1,"steps":{"kind":"connect","seq":1,
        "startedAt":5,"newField":true,"steps":[{"kind":"teleport","state":"done",
        "startedAt":5,"ms":3,"note":"quantum","extra":[1]}]}}"#;
    let wire: StatusWire = serde_json::from_str(json).expect("reads");
    let steps = wire.steps.expect("steps");
    assert_eq!(steps.steps[0].kind, StepKind::Other);
    assert_eq!(steps.steps[0].note, Some(StepNote::Other));
}

/// connectlive-a5/b2: a newer service's step state and outcome this build does not know
/// still decode (to the neutral fallback), so the status push never drops this app's link.
#[test]
fn a_newer_services_state_and_outcome_still_read() {
    use vpnte_tunnel::api::{OpOutcome, StepState};
    let json = r#"{"running":false,"steps":{"kind":"switch","seq":2,"startedAt":5,
        "steps":[{"kind":"proof","state":"skipped","startedAt":5}],
        "end":{"outcome":"superseded","ms":9}}}"#;
    let wire: StatusWire = serde_json::from_str(json).expect("reads");
    let steps = wire.steps.expect("steps");
    assert_eq!(steps.steps[0].state, StepState::Other);
    assert_eq!(steps.end.map(|e| e.outcome), Some(OpOutcome::Other));
}

/// The opt-in is a request of its own: `{"type":"steps"}` (an older service's decoder
/// refuses the type, still reads the id and answers `badRequest`).
#[test]
fn the_steps_request_reads() {
    let frame = crate::proto::ClientFrame {
        id: 5,
        request: crate::proto::Request::Steps,
    };
    let json = serde_json::to_string(&frame).expect("json");
    assert_eq!(json, r#"{"id":5,"request":{"type":"steps"}}"#);
    let back: crate::proto::ClientFrame = serde_json::from_str(&json).expect("reads");
    assert_eq!(back, frame);
    assert_eq!(crate::proto::frame::request_id(json.as_bytes()), Some(5));
}
