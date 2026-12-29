//! The service's leak self-test in the status (p-svc-recheck): its session's user reads it in
//! protocol 2, pushed and answered; a version-1 client and other users never get the field.
//! Since protocol 3 (p-smart-lists) a version-1 client is refused at its `Hello`.
use vpnte_base::types::UnixMs;
use vpnte_probes::leak::SelfTestResult;
use vpnte_tunnel::api::CaptureKind;

use super::*;

fn sample(at: UnixMs) -> SelfTestResult {
    SelfTestResult {
        at,
        kill_switch: KillSwitchLevel::Standard,
        default_v4: Some("198.51.100.7".parse().expect("ip")),
        probes: Vec::new(),
        inspection_complete: true,
        cross_checked: true,
        services_disagree: None,
        cancelled: false,
        default_direct: false,
    }
}

fn measured(at: UnixMs) -> SessionTest {
    SessionTest {
        session: NativeSession::started(1).expect("first session"),
        active: CancellationToken::new(),
        result: sample(at),
    }
}

#[test]
fn older_clients_keep_unknown_control_results_inconclusive() {
    use vpnte_probes::leak::{AddrProbe, Reach, Why};
    let mut wire = crate::proto::StatusWire::from(&TunStatus::default());
    let mut result = sample(1);
    result.cross_checked = false;
    result.probes.push(AddrProbe {
        alias: "adapter".into(),
        local: "192.168.1.4".parse().unwrap(),
        reach: Reach::Inconclusive {
            curl_exit: Some(28),
            why: Why::Control,
        },
        stderr_tail: None,
    });
    wire.self_test = Some(result);
    for protocol in [4, 5] {
        let sent = wire.clone().speak(protocol).self_test.unwrap();
        assert!(!sent.inspection_complete);
        assert_eq!(
            sent.probes[0].reach,
            Reach::Inconclusive {
                curl_exit: Some(28),
                why: Why::Curl
            }
        );
    }
}

/// Register before opening the pipe, as in the service. An already connected
/// client would see fresh results only when some other status event arrived.
async fn tun_session(h: &Harness) -> (Raw, watch::Sender<Option<SessionTest>>) {
    let results = watch::channel(None).0;
    h.host.report_self_tests(results.subscribe());
    let mut c = Raw::open(h).await;
    c.send(2, local_start(KillSwitchLevel::Standard)).await;
    assert!(matches!(c.answer(2).await, ServerFrame::Reply { .. }));
    h.runtime
        .status
        .send_modify(|s| s.capture = Some(CaptureKind::Tun));
    (c, results)
}

/// The next pushed status that carries a self-test, within 5 s.
async fn pushed_self_test(c: &mut Raw, expected: UnixMs) -> SelfTestResult {
    loop {
        if let ServerFrame::Event { event } = c.next().await
            && let Event::Status(status) = *event
            && let Some(result) = status.self_test
            && result.at == expected
        {
            return result;
        }
    }
}

async fn status_reply(c: &mut Raw, id: u64) -> crate::proto::StatusReply {
    c.send(id, Request::Status).await;
    match c.answer(id).await {
        ServerFrame::Reply { reply, .. } => match *reply {
            Reply::Status(status) => *status,
            other => panic!("not a status: {other:?}"),
        },
        other => panic!("refused: {other:?}"),
    }
}

/// RU audit item 11: a new result is pushed at once with the status and is in the answer to
/// `Status`; the app shows it as it shows its own runs.
#[tokio::test]
async fn the_self_test_reaches_its_sessions_user() {
    let h = harness();
    let (mut c, results) = tun_session(&h).await;
    results.send_replace(Some(measured(7)));
    assert_eq!(pushed_self_test(&mut c, 7).await.at, 7);
    let reply = status_reply(&mut c, 3).await;
    assert_eq!(reply.tunnel.self_test.map(|r| r.at), Some(7));
    // Not a TUN session any more (proxy capture): nothing to show.
    h.runtime
        .status
        .send_modify(|s| s.capture = Some(CaptureKind::Proxy));
    assert_eq!(status_reply(&mut c, 4).await.tunnel.self_test, None);
}

/// Review live2-a3 (protocol 5): the service's own self-test is labelled with the scope the run
/// was built with, which the run reports, never the stored inputs: the app hands new inputs over
/// at every attach and list update, and the running session does not use them.
#[tokio::test]
async fn the_self_test_takes_the_scope_the_run_reports() {
    let h = harness();
    let (mut c, results) = tun_session(&h).await;
    // The run was built for the listed apps only; the stored inputs say every app.
    h.runtime.status.send_modify(|s| s.listed_only = Some(true));
    results.send_replace(Some(measured(8)));
    let pushed = pushed_self_test(&mut c, 8).await;
    assert!(
        pushed.default_direct,
        "the listed-only run's read went direct"
    );
    // And the other way: a run built for every app is never relabelled listed-only.
    h.runtime
        .status
        .send_modify(|s| s.listed_only = Some(false));
    results.send_replace(Some(measured(9)));
    let pushed = pushed_self_test(&mut c, 9).await;
    assert_eq!(pushed.at, 9);
    assert!(!pushed.default_direct);
}

/// Protocol compatibility one version back: a version-1 app refuses unknown fields, so it never
/// gets `selfTest`; since protocol 3 it is refused at its `Hello`, and the app one version back
/// (which reads `selfTest`) is welcomed at its version.
#[tokio::test]
async fn a_version_1_client_never_gets_the_self_test() {
    let h = harness();
    let pipe = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(&h.name)
        .expect("open");
    let mut c = Raw(pipe);
    let hello = |protocol| Hello {
        protocol,
        app_version: "2.0.0".into(),
    };
    c.send(1, Request::Hello(hello(1))).await;
    assert!(matches!(
        c.answer(1).await,
        ServerFrame::Failed { error, .. } if error.code == ErrorCode::Version
    ));
    let h = harness();
    let pipe = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(&h.name)
        .expect("open");
    let mut c = Raw(pipe);
    let back = crate::proto::PROTOCOL - 1;
    c.send(1, Request::Hello(hello(back))).await;
    assert!(matches!(
        c.answer(1).await,
        ServerFrame::Reply { reply, .. }
            if matches!(*reply, Reply::Welcome { protocol, .. } if protocol == back)
    ));
}

#[tokio::test]
async fn a_test_older_than_the_current_run_is_not_its_result() {
    let h = harness();
    let (mut c, results) = tun_session(&h).await;
    h.runtime.status.send_modify(|s| s.started_at = Some(100));
    results.send_replace(Some(measured(99)));
    assert!(status_reply(&mut c, 3).await.tunnel.self_test.is_none());
    results.send_replace(Some(measured(101)));
    assert_eq!(
        status_reply(&mut c, 4).await.tunnel.self_test.map(|r| r.at),
        Some(101)
    );
}

#[tokio::test]
async fn only_the_current_native_run_and_upstream_can_supply_a_self_test() {
    let h = harness();
    let (mut c, results) = tun_session(&h).await;
    results.send_replace(Some(measured(20)));
    assert_eq!(pushed_self_test(&mut c, 20).await.at, 20);

    // Same PID and uptime, and the old run finished *after* the new start.
    // The completion time alone would still have passed the original test.
    h.runtime
        .status
        .send_modify(|s| s.native_session = NativeSession::started(2));
    results.send_replace(Some(measured(200)));
    assert!(status_reply(&mut c, 3).await.tunnel.self_test.is_none());

    let mut next = measured(201);
    next.session = NativeSession::started(2).expect("new run");
    results.send_replace(Some(next.clone()));
    assert_eq!(pushed_self_test(&mut c, 201).await.at, 201);
    h.runtime
        .status
        .send_modify(|s| s.native_session.as_mut().expect("same start").switch = 1);
    assert!(status_reply(&mut c, 4).await.tunnel.self_test.is_none());

    next.session.switch = 1;
    next.result.at = 202;
    results.send_replace(Some(next.clone()));
    assert_eq!(
        status_reply(&mut c, 5).await.tunnel.self_test.map(|r| r.at),
        Some(202)
    );
    next.active.cancel();
    assert!(status_reply(&mut c, 6).await.tunnel.self_test.is_none());

    next.active = CancellationToken::new();
    results.send_replace(Some(next));
    h.runtime.status.send_modify(|s| s.native_session = None);
    assert!(status_reply(&mut c, 7).await.tunnel.self_test.is_none());
}
