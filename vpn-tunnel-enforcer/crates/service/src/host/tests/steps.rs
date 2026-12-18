//! The operation steps in the status (p-connect-live): a client that did not ask never gets the
//! field (an app before it refuses unknown fields at protocol 5 too); after `Request::Steps` the
//! status carries them, pushed at once and in the `Status` reply; only to the session's own user
//! (review connectlive-b3).
use vpnte_tunnel::api::{OpKind, OpSteps};

use super::*;

fn with_steps(seq: u64) -> OpSteps {
    OpSteps {
        kind: OpKind::Connect,
        seq,
        started_at: 1_700_000_000_000,
        steps: Vec::new(),
        end: None,
    }
}

/// The next status the client is pushed.
async fn next_status(c: &mut Raw) -> crate::proto::StatusWire {
    loop {
        if let ServerFrame::Event { event } = c.next().await
            && let Event::Status(status) = *event
        {
            return *status;
        }
    }
}

/// The connected client owns the runtime's session (as after his start).
fn own(h: &Harness) {
    let user = h.host.controller.lock().as_ref().map(|(_, u)| u.clone());
    h.host.set_session_user(user);
}

#[tokio::test]
async fn steps_reach_only_a_client_that_asked() {
    let h = harness();
    let mut c = Raw::open(&h).await;
    own(&h);
    h.runtime
        .status
        .send_modify(|s| s.steps = Some(with_steps(1)));
    assert_eq!(next_status(&mut c).await.steps, None, "not asked: no field");
    c.send(2, Request::Status).await;
    let ServerFrame::Reply { reply, .. } = c.answer(2).await else {
        panic!("a status reply");
    };
    let Reply::Status(status) = *reply else {
        panic!("a status reply");
    };
    assert_eq!(status.tunnel.steps, None);

    c.send(3, Request::Steps).await;
    let mut pushed = None;
    let done = loop {
        match c.next().await {
            ServerFrame::Event { event } => {
                if let Event::Status(status) = *event {
                    pushed = Some(status.steps);
                }
            }
            ServerFrame::Reply { id: 3, reply } => break *reply,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(done, Reply::Done { removing: false });
    assert_eq!(
        pushed,
        Some(Some(with_steps(1))),
        "the current steps at once"
    );
    h.runtime
        .status
        .send_modify(|s| s.steps = Some(with_steps(2)));
    assert_eq!(next_status(&mut c).await.steps, Some(with_steps(2)));
    c.send(4, Request::Status).await;
    let ServerFrame::Reply { reply, .. } = c.answer(4).await else {
        panic!("a status reply");
    };
    let Reply::Status(status) = *reply else {
        panic!("a status reply");
    };
    assert_eq!(status.tunnel.steps, Some(with_steps(2)));
}

/// The steps answered to the client's `Status` request.
async fn asked(c: &mut Raw, id: u64) -> Option<OpSteps> {
    c.send(id, Request::Status).await;
    let ServerFrame::Reply { reply, .. } = c.answer(id).await else {
        panic!("a status reply");
    };
    let Reply::Status(status) = *reply else {
        panic!("a status reply");
    };
    status.tunnel.steps
}

/// Review connectlive-b3: another Windows user's operation (its reasons and timings) never
/// reaches this client: not while that session is kept, and not after his Hello ended it and
/// his own start was turned away before its first step; his next operation does.
#[tokio::test]
async fn another_users_steps_never_reach_this_client() {
    let h = harness();
    h.host.set_session_user(Some("S-1-5-21-1-2-3-1002".into()));
    h.runtime
        .status
        .send_modify(|s| s.steps = Some(with_steps(1)));
    let mut c = Raw::open(&h).await;
    assert!(
        h.host.session_user.lock().user().is_none(),
        "the Hello ended it"
    );
    c.send(2, Request::Steps).await;
    let _ = c.answer(2).await;
    assert_eq!(asked(&mut c, 3).await, None, "nobody's session");
    own(&h);
    assert_eq!(asked(&mut c, 4).await, None, "still the other user's");
    h.runtime
        .status
        .send_modify(|s| s.steps = Some(with_steps(2)));
    assert_eq!(asked(&mut c, 5).await, Some(with_steps(2)), "his own");
}
