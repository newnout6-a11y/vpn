//! p-connect-live: which operation's steps the start page shows, and how the app completes them
//! (the headline after the lane's «Подключено», the Proxy-mode system-proxy step, the exit's
//! country on the proof).
use vpnte_base::types::Owner;
use vpnte_core::ops::{CorrelationId, OpId, OpKind as LaneOp, OpMeta, OpStatus, Source};
use vpnte_profiles::countries::Iso2;
use vpnte_tunnel::api::{
    CaptureKind, OpEnd, OpKind, OpOutcome, OpSteps, Step, StepKind, StepState, TunStatus,
};
use vpnte_tunnel::fsm::{Transition, TunnelSnapshot, TunnelState};
use vpnte_view::swiss::steps::{self as view, Outcome};

use super::project;
use crate::svc_tunnel::ProxyStep;

const T0: i64 = 1_700_000_000_000;

fn step(kind: StepKind, state: StepState, ms: Option<u64>) -> Step {
    Step {
        kind,
        state,
        started_at: T0,
        ms,
        until: None,
        note: None,
        reason: None,
    }
}

fn status(steps: Vec<Step>, end: Option<OpOutcome>, capture: Option<CaptureKind>) -> TunStatus {
    TunStatus {
        capture,
        proven_exit: Some("203.0.113.50".parse().expect("ip")),
        steps: Some(OpSteps {
            kind: OpKind::Connect,
            seq: 1,
            started_at: T0,
            steps,
            end: end.map(|outcome| OpEnd {
                outcome,
                ms: 2_100,
                reason: None,
            }),
        }),
        ..TunStatus::default()
    }
}

fn lane(started_at: i64) -> OpMeta {
    OpMeta {
        id: OpId::next(),
        correlation: CorrelationId::new(),
        owner: Owner::Manual,
        source: Source::Ui,
        kind: LaneOp::Connect,
        started_at,
        deadline: None,
        status: OpStatus::Running,
        category: None,
    }
}

fn snap(state: TunnelState, transition: Option<Transition>, op: Option<OpMeta>) -> TunnelSnapshot {
    TunnelSnapshot {
        state,
        transition,
        operation: op,
        ..TunnelSnapshot::default()
    }
}

/// The steps of a connect show while it runs; its headline waits for the lane's «Подключено»;
/// a stop hides a done connect, never a failed one; a lane operation newer than the steps (the
/// next connect before its first step) shows none.
#[test]
fn the_page_shows_the_steps_while_what_they_left_stands() {
    let proof = || step(StepKind::Proof, StepState::Done, Some(900));
    let connecting = snap(
        TunnelState::Disconnected,
        Some(Transition::Connecting),
        Some(lane(T0)),
    );
    let running = status(
        vec![step(StepKind::Proof, StepState::Running, None)],
        None,
        None,
    );
    let shown = project::steps_view(&connecting, &running, None, None).expect("shown");
    assert_eq!(shown.end, None);
    let done = status(vec![proof()], Some(OpOutcome::Ok), Some(CaptureKind::Tun));
    let held = project::steps_view(&connecting, &done, None, None).expect("shown");
    assert_eq!(held.end, None, "no headline before the lane says connected");
    let connected = snap(TunnelState::Connected, None, None);
    let shown = project::steps_view(&connected, &done, None, None).expect("shown");
    assert_eq!(
        shown.end.map(|e| (e.outcome, e.ms)),
        Some((Outcome::Ok, 2_100))
    );
    let off = snap(TunnelState::Disconnected, None, None);
    assert_eq!(project::steps_view(&off, &done, None, None), None);
    let failed = status(vec![proof()], Some(OpOutcome::Failed), None);
    assert!(project::steps_view(&off, &failed, None, None).is_some());
    let next = snap(
        TunnelState::Disconnected,
        Some(Transition::Connecting),
        Some(lane(T0 + 60_000)),
    );
    assert_eq!(project::steps_view(&next, &failed, None, None), None);
}

/// A Proxy-mode connect ends with the app's system-proxy step, which extends the total; the
/// proof carries the proven exit's country when the geo is for that address.
#[test]
fn a_proxy_connect_ends_with_its_system_proxy_step() {
    let connected = snap(TunnelState::Connected, None, None);
    let done = status(
        vec![step(StepKind::Proof, StepState::Done, Some(900))],
        Some(OpOutcome::Ok),
        Some(CaptureKind::Proxy),
    );
    let written = ProxyStep {
        started_at: T0 + 2_100,
        ms: Some(300),
        ok: true,
    };
    let geo = Some((
        "203.0.113.50".parse().expect("ip"),
        Iso2::new("NL").expect("NL"),
    ));
    let shown = project::steps_view(&connected, &done, geo, Some(written)).expect("shown");
    let kinds: Vec<view::StepKind> = shown.steps.iter().map(|s| s.kind).collect();
    assert_eq!(kinds, [view::StepKind::Proof, view::StepKind::SystemProxy]);
    assert_eq!(shown.steps[0].country.as_deref(), Some("NL"));
    assert_eq!(shown.end.map(|e| e.ms), Some(2_400));
    let writing = ProxyStep {
        ms: None,
        ..written
    };
    let shown = project::steps_view(&connected, &done, None, Some(writing)).expect("shown");
    assert_eq!(shown.end, None, "the write runs: not done yet");
    let earlier = ProxyStep {
        started_at: T0 - 5_000,
        ..written
    };
    let shown = project::steps_view(&connected, &done, None, Some(earlier)).expect("shown");
    assert_eq!(shown.steps.len(), 1, "another connect's write");
}

/// connectlive-a2/b1: a new connect or switch that ended before the runtime began an op (no
/// server, the service stopped or refused) hides the previous attempt's failure instead of
/// showing it as its own result; a stop is no attempt, so what it ended stands.
#[test]
fn an_attempt_that_never_reached_the_runtime_hides_the_previous_failure() {
    let failed = status(
        vec![step(StepKind::Proof, StepState::Failed, Some(15_000))],
        Some(OpOutcome::Failed),
        Some(CaptureKind::Tun),
    );
    let ended = |kind: LaneOp, status: OpStatus| OpMeta {
        kind,
        status,
        ..lane(T0 + 60_000)
    };
    for (kind, how) in [
        (LaneOp::Connect, OpStatus::Error),
        (LaneOp::Connect, OpStatus::Cancelled),
        (LaneOp::Rotation, OpStatus::Error),
    ] {
        let refused = snap(TunnelState::Disconnected, None, Some(ended(kind, how)));
        assert_eq!(
            project::steps_view(&refused, &failed, None, None),
            None,
            "{kind:?} {how:?}"
        );
    }
    let stopped = snap(
        TunnelState::Disconnected,
        None,
        Some(ended(LaneOp::Disconnect, OpStatus::Success)),
    );
    assert!(project::steps_view(&stopped, &failed, None, None).is_some());
    let own = snap(
        TunnelState::Disconnected,
        None,
        Some(OpMeta {
            status: OpStatus::Error,
            ..lane(T0)
        }),
    );
    assert!(
        project::steps_view(&own, &failed, None, None).is_some(),
        "the attempt's own failure"
    );
}

/// connectlive-a5/b2: a newer service's step state and outcome this build does not know show
/// without a claim: the step as cut short, the operation without a line.
#[test]
fn an_unknown_state_and_outcome_show_without_a_claim() {
    let connected = snap(TunnelState::Connected, None, None);
    let newer = status(
        vec![step(StepKind::Proof, StepState::Other, Some(900))],
        Some(OpOutcome::Other),
        Some(CaptureKind::Tun),
    );
    let shown = project::steps_view(&connected, &newer, None, None).expect("shown");
    assert_eq!(shown.steps[0].state, view::StepState::Stopped);
    assert_eq!(shown.end, None);
}

#[test]
fn proxy_write_time_is_counted_across_extreme_timestamps() {
    let connected = snap(TunnelState::Connected, None, None);
    for (start, write, ms, expected) in [
        (0, 500, u64::MAX, u64::MAX),
        (i64::MIN, i64::MAX, 300, u64::MAX),
        (i64::MAX - 500, i64::MAX, 10_000, 10_500),
    ] {
        let mut done = status(Vec::new(), Some(OpOutcome::Ok), Some(CaptureKind::Proxy));
        done.steps.as_mut().unwrap().started_at = start;
        let written = ProxyStep {
            started_at: write,
            ms: Some(ms),
            ok: true,
        };
        let shown = project::steps_view(&connected, &done, None, Some(written)).expect("shown");
        assert_eq!(shown.end.map(|e| e.ms), Some(expected));
    }
}
