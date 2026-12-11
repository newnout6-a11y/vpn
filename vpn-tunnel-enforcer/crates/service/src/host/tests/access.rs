//! Who may do what before and without the controller slot, and how much a client may hold
//! (reviews service-a4 / a7 / b2 / b7).
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

use super::*;
use crate::host::MAX_UNIDENTIFIED;
use crate::host::conn::MAX_PENDING;

/// Review service-a7: an uninstaller's `ForgetMe` is answered while another connection holds
/// the slot.
#[tokio::test]
async fn forget_me_needs_no_controller_slot() {
    let h = harness();
    let mut app = connect(&h).await;
    app.hello("2.0.0").await.expect("hello");
    let mut uninstaller = connect(&h).await;
    assert_eq!(
        uninstaller.call(Request::ForgetMe).await.expect("forget"),
        Reply::Done { removing: true }
    );
    wait_for("removal", || h.removed.load(Ordering::SeqCst) == 1).await;
}

/// Review service-b7: the same Windows user's second connection is told that his own previous
/// connection still holds the service, not that another user does.
#[tokio::test]
async fn the_same_user_is_not_told_another_user_is_connected() {
    let h = harness();
    let mut first = connect(&h).await;
    first.hello("2.0.0").await.expect("first hello");
    let mut second = connect(&h).await;
    match second.hello("2.0.0").await.expect_err("busy") {
        CallError::Service(e) => {
            assert_eq!(e.code, ErrorCode::Busy);
            assert_eq!(e.msg.key, "service.pipe.busySelf");
        }
        CallError::Pipe(e) => panic!("pipe error: {e:?}"),
    }
}

/// Review service-a4: a first frame larger than a greeting is refused before anything is read
/// or held for it.
#[tokio::test]
async fn a_big_first_frame_is_refused_at_once() {
    let h = harness();
    let mut pipe = ClientOptions::new().open(&h.name).expect("open");
    let prefix = u32::try_from(1usize << 20).expect("len").to_le_bytes();
    pipe.write_all(&prefix).await.expect("prefix");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), pipe.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(Ok(0) | Err(_))),
        "closed, not waiting for 1 MiB: {read:?}"
    );
}

/// Review service-a4: connections that never say hello are bounded; the next one is closed at
/// once, and the slots come back when they go.
#[tokio::test]
async fn connections_without_a_hello_are_bounded() {
    let h = harness();
    let mut silent = Vec::new();
    for _ in 0..MAX_UNIDENTIFIED {
        silent.push(open(&h).await);
    }
    let mut extra = open(&h).await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), extra.read(&mut byte)).await;
    assert!(matches!(read, Ok(Ok(0) | Err(_))), "closed: {read:?}");
    drop(silent);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut c = connect(&h).await;
    c.hello("2.0.0").await.expect("a slot is free again");
}

/// Opens the pipe, waiting while the server creates its next instance.
async fn open(h: &Harness) -> tokio::net::windows::named_pipe::NamedPipeClient {
    for _ in 0..200 {
        match ClientOptions::new().open(&h.name) {
            Ok(pipe) => return pipe,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    panic!("the pipe never had a free instance");
}

/// Review service-b2: what the runtime reports about a session (an engine's stderr, a server's
/// fault) goes only to the user who started it; a controller that started nothing sees none.
#[tokio::test]
async fn the_last_fault_goes_only_to_the_user_who_started_the_session() {
    let h = harness();
    let mut c = connect(&h).await;
    c.hello("2.0.0").await.expect("hello");
    let status = |reply| match reply {
        Reply::Status(s) => s.recent_fault,
        other => panic!("{other:?}"),
    };
    let before = c.call(Request::Status).await.expect("status");
    assert_eq!(status(before), None, "nobody's session yet");
    c.call(local_start(KillSwitchLevel::Off))
        .await
        .expect("start");
    let after = c.call(Request::Status).await.expect("status");
    assert_eq!(status(after), Some(OutboundFault::TlsHandshakeFailed));
}

/// Review service-a4: the controller has at most `MAX_PENDING` requests in flight; its further
/// frames wait unread until one finishes, then every request is answered.
#[tokio::test]
async fn requests_in_flight_are_bounded() {
    let h = harness();
    let mut c = Raw::open(&h).await;
    h.kill.gate.send_replace(false);
    let total = MAX_PENDING as u64 + 8;
    for id in 0..total {
        c.send(id + 2, Request::Status).await;
    }
    let bound = MAX_PENDING as u32;
    wait_for("the bound is reached", || {
        h.kill.asking.load(Ordering::SeqCst) == bound
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        h.kill.asking.load(Ordering::SeqCst),
        bound,
        "no more at once"
    );
    h.kill.gate.send_replace(true);
    let mut answered = 0;
    while answered < total {
        if let ServerFrame::Reply { .. } = c.next().await {
            answered += 1;
        }
    }
    assert_eq!(h.kill.asking.load(Ordering::SeqCst), total as u32);
}

/// The same policy gates the initial push, later status events and explicit requests.
/// This is a private test pipe, not an installed service; all payloads are synthetic.
#[tokio::test]
async fn status_stream_and_request_follow_the_same_owner() {
    use vpnte_tunnel::api::{ProxyEndpoint, SessionEndpoints};

    let h = harness();
    let endpoint = ProxyEndpoint {
        port: 1,
        user: "fixture".into(),
        pass: "fixture".into(),
    };
    h.runtime.status.send_modify(|s| {
        s.running = true;
        s.session = Some(SessionEndpoints {
            clash_port: 2,
            clash_secret: "fixture".into(),
            direct: endpoint.clone(),
            probe: Some(endpoint),
            tun_luid: None,
            tun_alias: None,
            proxy_port: None,
            logs: Vec::new(),
        });
        s.proven_exit = Some("192.0.2.7".parse().expect("documentation address"));
        s.domain_rules = Some(vpnte_tunnel::api::RuleSetProof([7; 32]));
    });
    let mut c = Raw::open(&h).await;
    for (id, own) in [(2, false), (3, true), (4, false)] {
        if id > 2 {
            let client = h.host.controller.lock().clone().expect("controller").1;
            *h.host.session_user.lock() = own.then_some(client);
            h.runtime.status.send_modify(|_| {});
        }
        let ServerFrame::Event { event } = c.next().await else {
            panic!("expected status event");
        };
        let Event::Status(status) = *event else {
            panic!("expected status");
        };
        assert_eq!(status.session.is_some(), own);
        assert_eq!(status.proven_exit.is_some(), own);
        assert_eq!(status.recent_fault.is_some(), own);
        c.send(id, Request::Status).await;
        let ServerFrame::Reply { reply, .. } = c.answer(id).await else {
            panic!("expected reply");
        };
        let Reply::Status(reply) = *reply else {
            panic!("expected status");
        };
        assert_eq!(reply.tunnel.session, status.session);
        assert_eq!(reply.tunnel.proven_exit, status.proven_exit);
        assert_eq!(reply.recent_fault, status.recent_fault);
        // No proof in the initial push, for an owner without opt-in or after
        // ownership ended (even though the same pipe still has that opt-in).
        assert_eq!(status.domain_rules, None);
        assert_eq!(reply.tunnel.domain_rules, None);
        if own {
            c.send(20, Request::RuleProof).await;
            let mut proof = None;
            loop {
                match c.next().await {
                    ServerFrame::Event { event } => {
                        if let Event::Status(status) = *event {
                            proof = status.domain_rules;
                        }
                    }
                    ServerFrame::Reply { id: 20, .. } => break,
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(proof, Some(vpnte_tunnel::api::RuleSetProof([7; 32])));
            c.send(21, Request::Status).await;
            let ServerFrame::Reply { reply, .. } = c.answer(21).await else {
                panic!("status")
            };
            let Reply::Status(after) = *reply else {
                panic!("status")
            };
            assert_eq!(after.tunnel.domain_rules, proof);
        }
    }
}

#[tokio::test]
async fn a_failed_foreign_stop_preserves_ownership_and_releases_the_slot() {
    let h = harness();
    let old = "S-1-5-21-99-98-97-9999";
    *h.host.session_user.lock() = Some(old.into());
    *h.runtime.last_exit.lock() = Some(ExitInfo {
        at: 43,
        code: Some(0),
        stderr_tail: "old session fixture".into(),
        user_initiated: true,
        graceful: true,
    });
    h.runtime.stop_unconfirmed.store(true, Ordering::SeqCst);
    let mut first = connect(&h).await;
    assert_eq!(
        code(first.hello("2.0.0").await.expect_err("retry")),
        ErrorCode::Busy
    );
    assert!(h.host.owns_status(old));
    assert!(h.host.controller.lock().is_none());
    h.runtime.stop_unconfirmed.store(false, Ordering::SeqCst);
    let mut next = connect(&h).await;
    next.hello("2.0.0").await.expect("retry");
    next.call(local_start(KillSwitchLevel::Off))
        .await
        .expect("start");
    let Reply::Status(status) = next.call(Request::Status).await.expect("status") else {
        panic!("expected status");
    };
    assert!(status.last_exit.is_none(), "not the previous owner's exit");
    h.runtime.last_exit.lock().as_mut().expect("fixture").at += 1;
    let Reply::Status(status) = next.call(Request::Status).await.expect("status") else {
        panic!("expected status");
    };
    assert_eq!(status.last_exit.expect("new run").at, 44);
}

#[tokio::test]
async fn last_leave_retries_an_unproven_process_exit_before_removing_protection() {
    let h = harness();
    let mut c = connect(&h).await;
    c.hello("2.0.0").await.expect("hello");
    c.call(local_start(KillSwitchLevel::Standard))
        .await
        .expect("start");
    h.runtime.stop_unconfirmed.store(true, Ordering::SeqCst);
    let err = c.call(Request::ForgetMe).await.expect_err("still alive");
    assert_eq!(code(err), ErrorCode::Failed);
    assert_eq!(h.kill.level(), KillSwitchLevel::Standard);
    assert_eq!(h.removed.load(Ordering::SeqCst), 0);
    h.runtime.stop_unconfirmed.store(false, Ordering::SeqCst);
    assert_eq!(
        c.call(Request::ForgetMe).await.expect("retry"),
        Reply::Done { removing: true }
    );
    wait_for("removal", || h.removed.load(Ordering::SeqCst) == 1).await;
}
