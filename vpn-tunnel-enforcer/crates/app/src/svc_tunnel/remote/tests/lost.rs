//! connectlive-a1: a link lost while an operation runs (no running session yet: a start's proof,
//! a recovery's pause) takes the open operation with it, so the start page never ticks a step
//! that can no longer end; an operation that ended stays, its result is real.
use vpnte_tunnel::api::{OpEnd, OpKind, OpOutcome, OpSteps};

use super::*;

fn op(end: Option<OpEnd>) -> TunStatus {
    TunStatus {
        steps: Some(OpSteps {
            kind: OpKind::Connect,
            seq: 1,
            started_at: 1_700_000_000_000,
            steps: Vec::new(),
            end,
        }),
        ..TunStatus::default()
    }
}

#[test]
fn a_lost_link_takes_an_open_operation_with_it() {
    let dir = TempDir::new("remote-lost-op");
    let r = Remote::absent(Arc::new(Store::<ProtectionDoc>::open(&dir.0)));
    r.0.status.send_replace(op(None));
    super::super::on_lost(&r.0);
    assert_eq!(r.0.status.borrow().steps, None, "nothing ticks on");

    let failed = OpEnd {
        outcome: OpOutcome::Failed,
        ms: 15_000,
        reason: None,
    };
    r.0.status.send_replace(op(Some(failed.clone())));
    super::super::on_lost(&r.0);
    let kept = r.0.status.borrow().steps.clone().and_then(|o| o.end);
    assert_eq!(kept, Some(failed), "an ended operation stays");
}

fn sample(at: vpnte_base::types::UnixMs) -> vpnte_probes::leak::SelfTestResult {
    let mut result = vpnte_probes::leak::SelfTestResult::cancelled(KillSwitchLevel::Standard);
    result.at = at;
    result.cancelled = false;
    result
}

fn report(at: vpnte_base::types::UnixMs) -> vpnte_service::proto::StatusWire {
    vpnte_service::proto::StatusWire {
        running: true,
        capture: Some(CaptureKind::Tun),
        self_test: Some(sample(at)),
        ..Default::default()
    }
}

#[test]
fn a_missing_sample_non_tun_status_and_link_loss_clear_visible_service_evidence() {
    use super::super::{on_lost, on_status};
    let dir = TempDir::new("remote-lost-sample");
    let r = Remote::absent(Arc::new(Store::<ProtectionDoc>::open(&dir.0)));
    let mut tests = r.self_tests();
    on_status(&r.0, report(1));
    assert_eq!(*tests.borrow_and_update(), Some(sample(1)));
    on_status(&r.0, report(1));
    assert!(
        !tests.has_changed().unwrap(),
        "a status resend is not a new test"
    );
    let mut missing = report(2);
    missing.self_test = None;
    on_status(&r.0, missing);
    assert!(tests.borrow().is_none());
    on_status(&r.0, report(3));
    let mut proxy = report(4);
    proxy.capture = Some(CaptureKind::Proxy);
    on_status(&r.0, proxy);
    assert!(tests.borrow().is_none());
    on_status(&r.0, report(5));
    let mut idle = report(6);
    idle.running = false;
    on_status(&r.0, idle);
    assert!(tests.borrow().is_none());
    on_status(&r.0, report(7));
    assert_eq!(*tests.borrow(), Some(sample(7)));
    on_lost(&r.0);
    assert!(tests.borrow().is_none());
}

#[test]
fn parked_samples_are_hidden_and_only_the_newest_is_shown_on_resume() {
    use super::super::{on_lost, on_status};
    let dir = TempDir::new("remote-parked-sample");
    let r = Remote::absent(Arc::new(Store::<ProtectionDoc>::open(&dir.0)));
    let tests = r.self_tests();
    on_status(&r.0, report(1));
    r.0.state.lock().waiting = true;
    on_status(&r.0, report(2));
    on_status(&r.0, report(3));
    assert!(tests.borrow().is_none());
    r.stop_waiting();
    assert_eq!(*tests.borrow(), Some(sample(3)));
    r.0.state.lock().waiting = true;
    on_status(&r.0, report(4));
    on_lost(&r.0);
    r.stop_waiting();
    assert!(
        tests.borrow().is_none(),
        "no resurrection after the link closed"
    );
}
