//! Reviews connectlive-a6/b5/b6: how a switch's steps end when no step failed. A committed
//! switch whose old slot kept running stands, with that as its note; a switch turned away by a
//! taken slot names it; a switch the core's crash cut short names the crash, not the user.
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use vpnte_base::Msg;
use vpnte_base::types::EnginePref;

use super::*;
use crate::api::{OpEnd, OpOutcome, OwnerCheck, Runtime, StepState};
use crate::runtime::TunnelHandle;

async fn running(w: &Arc<World>) -> TunnelHandle {
    let h = TunnelHandle::spawn(deps(w));
    h.start(
        vpn_req(XRAY_KEY, EnginePref::Xray),
        CancellationToken::new(),
    )
    .await
    .expect("slot start");
    h
}

async fn switch(h: &TunnelHandle) -> crate::api::SwitchReceipt {
    let owner: OwnerCheck = Arc::new(|| true);
    let next = vpn_req(XRAY_KEY_2, EnginePref::Xray);
    h.switch_upstream(next, CancellationToken::new(), owner)
        .await
        .expect("in place")
}

fn end_of(h: &TunnelHandle) -> OpEnd {
    let op = h.status().borrow().steps.clone().expect("steps");
    op.end.expect("ended")
}

fn reason(key: &'static str) -> Option<Msg> {
    Some(Msg::new(key))
}

/// b6: the traffic moved to the proven candidate; only the old slot's exit went unconfirmed.
/// The switch stands (verified, ok), the leftover is its note, and the next switch restarts.
#[tokio::test]
async fn a_committed_switch_with_its_old_slot_left_stands() {
    let w = World::new();
    let h = running(&w).await;
    w.slot_stop_stuck.store(true, Ordering::SeqCst);
    let sw = switch(&h).await;
    assert!(sw.committed && sw.verified(), "{sw:?}");
    assert!(!sw.previous_stopped);
    let end = end_of(&h);
    assert_eq!(end.outcome, OpOutcome::Ok);
    assert_eq!(end.reason, reason("tunnel.runtime.switch.previousLeft"));
    let op = h.status().borrow().steps.clone().expect("steps");
    assert!(
        op.steps.iter().all(|s| s.state == StepState::Done),
        "{op:?}"
    );
    let owner: OwnerCheck = Arc::new(|| true);
    let back = vpn_req(XRAY_KEY, EnginePref::Xray);
    let again = h
        .switch_upstream(back, CancellationToken::new(), owner)
        .await;
    assert!(again.is_none(), "the leftover's slot is not used in place");
}

/// a6: a candidate slot still taken (an earlier switch could not stop it) turns the switch
/// away before any step: the operation says why.
#[tokio::test]
async fn a_switch_turned_away_by_a_taken_slot_says_why() {
    let w = World::new();
    let h = running(&w).await;
    w.running.lock()[1] = true;
    let sw = switch(&h).await;
    assert!(!sw.committed, "{sw:?}");
    let end = end_of(&h);
    assert_eq!(end.outcome, OpOutcome::Failed);
    assert_eq!(end.reason, reason("tunnel.runtime.switch.slotBusy"));
    let owner: OwnerCheck = Arc::new(|| true);
    let next = vpn_req(XRAY_KEY_2, EnginePref::Xray);
    let again = h
        .switch_upstream(next, CancellationToken::new(), owner)
        .await;
    assert!(
        again.is_none(),
        "the next switch restarts instead of failing on the slot"
    );
}

/// b5: the core crashing while the candidate is checked cuts the switch short; the steps say
/// the core exited, never «Отменено» as if the user had cancelled.
#[tokio::test]
async fn a_switch_cut_short_by_a_crash_names_it() {
    let w = World::new();
    let h = running(&w).await;
    // No restart follows (auto-restart off): nothing replaces the switch's steps.
    w.auto_restart.store(false, Ordering::SeqCst);
    w.proof_ms.store(1_000, Ordering::SeqCst);
    let task = tokio::spawn({
        let h = h.clone();
        async move { switch(&h).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.core(0).crash();
    let sw = task.await.expect("switch task");
    assert!(!sw.committed, "{sw:?}");
    let end = end_of(&h);
    assert_eq!(end.outcome, OpOutcome::Failed);
    assert_eq!(end.reason, reason("tunnel.runtime.switch.coreExited"));
}
