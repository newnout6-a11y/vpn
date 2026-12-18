//! p-connect-live: a start records its steps as they happen, in order, with their times (virtual
//! time, the fake engines' delays), and a failed proof names its step and its reason.
use std::sync::atomic::Ordering;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::EnginePref;

use super::*;
use crate::api::{OpKind, OpOutcome, OpSteps, Runtime, StepKind, StepNote, StepState};
use crate::runtime::TunnelHandle;

/// An Xray key that dials a name (the fake lookup answers it).
const NAMED: &str = "vless://00000000-0000-4000-8000-000000000006@steps.example:443?security=tls&sni=example.com&type=tcp#Fake%20S";

fn tun_req() -> StartRequest {
    StartRequest {
        capture: CaptureKind::Tun,
        ..vpn_req(NAMED, EnginePref::Xray)
    }
}

fn steps_of(h: &TunnelHandle) -> OpSteps {
    h.status().borrow().steps.clone().expect("steps recorded")
}

fn near(got: Option<u64>, want: u64) -> bool {
    got.is_some_and(|ms| ms.abs_diff(want) <= 5)
}

/// A TUN start under the Standard kill switch keeps the serial order: the address, slot A, its
/// exit proof, then sing-box and the TUN; each step done with its own time, the operation ok
/// with the sum.
#[tokio::test(start_paused = true)]
async fn a_start_records_its_steps_in_order_with_times() {
    let w = World::new();
    w.resolve_ms.store(100, Ordering::SeqCst);
    w.slot_ready_ms.store(350, Ordering::SeqCst);
    w.proof_ms.store(300, Ordering::SeqCst);
    w.core_ready_ms.store(150, Ordering::SeqCst);
    w.capture_ready_ms.store(0, Ordering::SeqCst);
    let h = TunnelHandle::spawn(budget_deps(&w));
    h.start(tun_req(), CancellationToken::new())
        .await
        .expect("start");
    let op = steps_of(&h);
    assert_eq!(op.kind, OpKind::Connect);
    let kinds: Vec<StepKind> = op.steps.iter().map(|s| s.kind).collect();
    let want = [
        StepKind::Address,
        StepKind::Xray,
        StepKind::Proof,
        StepKind::SingBox,
        StepKind::Tun,
    ];
    assert_eq!(kinds, want, "{op:?}");
    assert!(
        op.steps.iter().all(|s| s.state == StepState::Done),
        "{op:?}"
    );
    let ms: Vec<Option<u64>> = op.steps.iter().map(|s| s.ms).collect();
    for (got, want) in ms.iter().zip([100, 350, 300, 150, 0]) {
        assert!(near(*got, want), "{ms:?}");
    }
    let notes: Vec<Option<StepNote>> = op.steps.iter().map(|s| s.note).collect();
    let want = [
        Some(StepNote::LookedUp),
        Some(StepNote::SlotA),
        Some(StepNote::Echo),
        None,
        None,
    ];
    assert_eq!(notes, want);
    let starts: Vec<_> = op.steps.iter().map(|s| s.started_at).collect();
    assert!(starts.windows(2).all(|p| p[0] <= p[1]), "{starts:?}");
    let end = op.end.expect("ended");
    assert_eq!(end.outcome, OpOutcome::Ok);
    assert!(near(Some(end.ms), 900), "{end:?}");
    assert!(h.status().borrow().running);
}

/// A proof that got nothing back fails its own step with the plain reason; nothing after it
/// ran, the operation failed, and its steps stay after the start returned.
#[tokio::test(start_paused = true)]
async fn a_failed_proof_names_its_step_and_reason() {
    let w = World::new();
    w.proofs_silent.store(1, Ordering::SeqCst);
    let h = TunnelHandle::spawn(budget_deps(&w));
    let err = h.start(tun_req(), CancellationToken::new()).await;
    assert!(err.is_err());
    let op = steps_of(&h);
    let last = op.steps.last().expect("a step");
    assert_eq!(last.kind, StepKind::Proof, "{op:?}");
    assert_eq!(last.state, StepState::Failed);
    let reason = last.reason.as_ref().map(|m| m.key.as_ref());
    assert_eq!(reason, Some("tunnel.runtime.exitSilent"));
    assert!(!op.steps.iter().any(|s| s.kind == StepKind::SingBox));
    let end = op.end.expect("ended");
    assert_eq!(end.outcome, OpOutcome::Failed);
    // The failed step says why; the operation does not say it twice.
    assert_eq!(end.reason, None);
    assert!(!h.status().borrow().running);
}

/// The next operation replaces the steps; a stop does not (the page keeps the last ones).
#[tokio::test(start_paused = true)]
async fn the_steps_stay_until_the_next_operation() {
    let w = World::new();
    let h = TunnelHandle::spawn(budget_deps(&w));
    h.start(tun_req(), CancellationToken::new())
        .await
        .expect("start");
    let first = steps_of(&h);
    h.stop(crate::api::StopOptions::default()).await;
    assert_eq!(steps_of(&h), first);
    h.start(tun_req(), CancellationToken::new())
        .await
        .expect("start");
    let second = steps_of(&h);
    assert_eq!(second.seq, first.seq + 1);
    assert_eq!(second.kind, OpKind::Connect);
}

/// An in-place switch is an operation of its own: the candidate's Xray slot B, its check through
/// that slot, the hand-over, then the proof through the tunnel; done, ok.
#[tokio::test]
async fn a_switch_records_its_steps() {
    let w = World::new();
    let h = TunnelHandle::spawn(deps(&w));
    h.start(
        vpn_req(XRAY_KEY, EnginePref::Xray),
        CancellationToken::new(),
    )
    .await
    .expect("slot start");
    let owner: crate::api::OwnerCheck = Arc::new(|| true);
    let next = vpn_req(XRAY_KEY_2, EnginePref::Xray);
    let sw = h
        .switch_upstream(next, CancellationToken::new(), owner)
        .await
        .expect("in place");
    assert!(sw.verified(), "{sw:?}");
    let op = steps_of(&h);
    assert_eq!(op.kind, OpKind::Switch);
    let kinds: Vec<StepKind> = op.steps.iter().map(|s| s.kind).collect();
    let want = [
        StepKind::Xray,
        StepKind::Candidate,
        StepKind::HandOver,
        StepKind::Proof,
    ];
    assert_eq!(kinds, want, "{op:?}");
    assert_eq!(op.steps[0].note, Some(StepNote::SlotB));
    assert!(
        op.steps.iter().all(|s| s.state == StepState::Done),
        "{op:?}"
    );
    assert_eq!(op.end.map(|e| e.outcome), Some(OpOutcome::Ok));
}

/// Review connectlive-a4: a native start whose server-name lookup found nothing goes on with
/// sing-box's own lookup; its address step says so, never «найден через DNS».
#[tokio::test(start_paused = true)]
async fn a_failed_pre_resolve_leaves_the_name_to_sing_box() {
    let w = World::new();
    *w.resolve_answer.lock() = Err(vpnte_engine::xray_config::ResolveFault::Failed);
    let h = TunnelHandle::spawn(budget_deps(&w));
    let named = NATIVE_KEY.replace("203.0.113.12", "native.example");
    let req = StartRequest {
        capture: CaptureKind::Tun,
        ..vpn_req(&named, EnginePref::SingBox)
    };
    let receipt = h.start(req, CancellationToken::new()).await.expect("start");
    let left = vpnte_base::Msg::new("tunnel.runtime.serverNotPreResolved");
    assert!(receipt.warnings.contains(&left), "{receipt:?}");
    let op = steps_of(&h);
    let address = (op.steps.iter())
        .find(|s| s.kind == StepKind::Address)
        .expect("an address step");
    assert_eq!(address.note, Some(StepNote::EngineLookup), "{op:?}");
}

/// Review connectlive-b4: a crash recovery's wait for the old TUN adapter is best effort; an
/// adapter not seen to go within it ends the step cut short, never done.
#[tokio::test]
async fn a_lingering_adapter_is_no_done_tun_gone() {
    let w = World::new();
    let h = TunnelHandle::spawn(deps(&w));
    h.start(local_req(), CancellationToken::new())
        .await
        .expect("start");
    w.gone.store(false, Ordering::SeqCst);
    let mut events = h.subscribe();
    w.core(0).crash();
    let restarted = |e: &crate::api::TunnelEvent| {
        matches!(
            e,
            crate::api::TunnelEvent::StartFinished { generation: 2, .. }
        )
    };
    until(&mut events, restarted).await;
    let op = steps_of(&h);
    assert_eq!(op.kind, OpKind::Recovery, "{op:?}");
    let gone = (op.steps.iter())
        .find(|s| s.kind == StepKind::TunGone)
        .expect("a tun-gone step");
    assert_eq!(gone.state, StepState::Stopped, "{op:?}");
}

/// Review connectlive-a7: while the helper service waits to restart a crashed run, the app's
/// failover starts a sibling (a start of origin Recovery). That start continues the crash's
/// recovery operation (its wait done), never a fresh connect.
#[tokio::test]
async fn an_outside_recovery_start_continues_the_recovery() {
    let w = World::new();
    let mut d = deps(&w);
    d.timings.backoff = [std::time::Duration::from_secs(60); 3];
    let h = TunnelHandle::spawn(d);
    h.start(local_req(), CancellationToken::new())
        .await
        .expect("start");
    let mut events = h.subscribe();
    w.core(0).crash();
    let scheduled =
        |e: &crate::api::TunnelEvent| matches!(e, crate::api::TunnelEvent::RestartScheduled { .. });
    until(&mut events, scheduled).await;
    let seq = steps_of(&h).seq;
    let sibling = StartRequest {
        origin: crate::api::Origin::Recovery,
        ..local_req()
    };
    h.start(sibling, CancellationToken::new())
        .await
        .expect("sibling start");
    let op = steps_of(&h);
    assert_eq!((op.kind, op.seq), (OpKind::Recovery, seq), "{op:?}");
    assert_eq!(op.steps[0].kind, StepKind::Backoff);
    assert_eq!(op.steps[0].state, StepState::Done);
    assert_eq!(op.end.map(|e| e.outcome), Some(OpOutcome::Ok));
}
