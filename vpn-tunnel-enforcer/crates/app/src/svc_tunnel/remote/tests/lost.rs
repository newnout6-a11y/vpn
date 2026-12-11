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
