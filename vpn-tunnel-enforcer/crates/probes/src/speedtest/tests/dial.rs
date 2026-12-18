//! a3 / b2: through a session every new connection is a handshake with the user's VPN server,
//! so each takes a slot of the server's shared budget; parallel streams share HTTP/2
//! connections; a second run within the minute waits for its slot, said as a countdown.
use super::super::dials::Dials;
use super::super::testh2::H2Server;
use super::*;
use crate::discipline::{MIN_GAP, budget};

/// A run against the HTTP/2 server: latency, sized downloads and the upload sink on one host.
fn h2_plan(server: &H2Server) -> Plan {
    Plan {
        download_round: round(4, 8, 256, 2 * 1024),
        upload_round: round(4, 8, 128, 1024),
        prior_knowledge: true,
        ..plan_at(|path| server.url(path))
    }
}

/// A Proxy-mode session as the probes see it: the VPN server's budget gates the run (the route
/// itself is the loopback server's).
fn through_session(name: &str) -> Connection {
    Connection {
        via: Via::Direct,
        profile: Some("poland1".into()),
        server: Some(Endpoint::server_name(name)),
    }
}

fn exit_check() -> FakeEgress {
    let exit: IpAddr = "198.51.100.9".parse().expect("ip");
    FakeEgress {
        reference: EgressRef {
            baseline: Some(exit),
            real_ip: None,
        },
        seen: Some(exit),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_share_a_connection_and_every_connection_takes_a_slot() {
    let server = H2Server::start().await;
    let plan = h2_plan(&server);
    let connection = through_session("speedtest-h2-budget.test");
    let endpoint = connection.server.clone().expect("server");
    let egress = exit_check();
    let (tx, _rx) = watch::channel(SpeedProgress::default());
    let result = measure(
        &connection,
        Some(&egress),
        &plan,
        &tx,
        &CancellationToken::new(),
    )
    .await
    .expect("run");
    // Latency, both rounds and their streams rode one HTTP/2 connection.
    assert_eq!(server.connections(), 1, "{result:?}");
    let (down, up) = (result.download_streams, result.upload_streams);
    assert!(down >= Some(4) && up >= Some(4), "{result:?}");
    // Every request is a stream of that connection: the warm-up, 5 timed, 4 + 4 at least.
    assert!(server.streams() >= 1 + 5 + 4 + 4, "{}", server.streams());
    // The budget saw each new connection of the run, no more: that one and the two exit-IP
    // samples through the session.
    assert_eq!(result.connections, Some(3), "{result:?}");
    assert_eq!(budget().reserved(&endpoint), 3);
    // A second run within the minute waits for the window: the page counts the wait down.
    let (tx, mut rx) = watch::channel(SpeedProgress::default());
    let cancel = CancellationToken::new();
    let second = {
        let (connection, plan, cancel) = (connection.clone(), plan.clone(), cancel.clone());
        tokio::spawn(async move { measure(&connection, None, &plan, &tx, &cancel).await })
    };
    let at = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|p| p.slot_at.is_some()))
        .await
        .expect("the wait is named")
        .expect("open")
        .slot_at
        .expect("slot");
    let wait = at - now_ms();
    // The window's wait (tens of seconds), not the 400 ms pace.
    assert!((30_000..=61_000).contains(&wait), "{wait} ms");
    cancel.cancel();
    let err = second.await.expect("task").expect_err("cancelled");
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert_eq!(
        budget().reserved(&endpoint),
        3,
        "the cancelled wait gave its slot back"
    );
    assert_eq!(server.connections(), 1, "nothing dialled meanwhile");
}

/// An HTTP/1.1 target needs a connection per stream: a round through a session opens only those
/// whose slot comes while it runs (the rest of the window is spent), never a burst.
#[tokio::test]
async fn http1_streams_open_only_within_the_budget() {
    let endpoint = Endpoint::server_name("speedtest-h1-slots.test");
    let dials = Dials::new(Some(endpoint.clone()), budget(), &CancellationToken::new());
    let round = Duration::from_secs(12);
    assert_eq!(
        dials.slots_within(3, round),
        3,
        "an idle server: one every 400 ms"
    );
    let now = tokio::time::Instant::now();
    budget()
        .reserve_at(&endpoint, now, Duration::ZERO)
        .expect("first");
    // Two more fit this minute, MIN_GAP apart; the next waits for the window.
    assert_eq!(dials.slots_within(3, round), 2);
    assert_eq!(
        dials.slots_within(3, MIN_GAP / 2),
        0,
        "not even the pace fits"
    );
    budget()
        .reserve_at(&endpoint, now + MIN_GAP, MIN_GAP)
        .expect("second");
    budget()
        .reserve_at(&endpoint, now + 2 * MIN_GAP, 2 * MIN_GAP)
        .expect("third");
    assert_eq!(dials.slots_within(3, round), 0);
    // The window frees one slot at 60 s, the next ones MIN_GAP after it.
    assert_eq!(dials.slots_within(3, Duration::from_millis(60_200)), 1);
    let direct = Dials::new(None, budget(), &CancellationToken::new());
    assert_eq!(
        direct.slots_within(16, Duration::ZERO),
        16,
        "a direct run needs no budget"
    );
}

/// A server held after a freeze verdict is not dialled into: the run ends at once with a calm
/// line saying when it can run.
#[tokio::test]
async fn a_held_server_is_not_dialled() {
    let server = H2Server::start().await;
    let plan = h2_plan(&server);
    let connection = through_session("speedtest-held.test");
    let endpoint = connection.server.clone().expect("server");
    budget().hold(&endpoint, crate::discipline::FREEZE_BACKOFF);
    let (tx, _rx) = watch::channel(SpeedProgress::default());
    let err = measure(&connection, None, &plan, &tx, &CancellationToken::new())
        .await
        .expect_err("held");
    assert_eq!(err.kind, ErrorKind::Conflict);
    assert_eq!(err.user_msg().key, "probes.speed.serverResting");
    assert_eq!(server.connections(), 0);
}
