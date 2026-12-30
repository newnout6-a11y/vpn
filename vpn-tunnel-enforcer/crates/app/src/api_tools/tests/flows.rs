//! The pages' flows over a fake tunnel (no engine, no Internet, no system change): a check of a
//! loopback site with the tunnel off, its history and push, a bad link, a cancelled check,
//! clearing, the routing test without a session, the speed test's path, the pushed session
//! flag, the progress bridge and the server-switch trigger.
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::types::{AdaptiveMode, Owner};
use vpnte_base::{AppResult, ErrorKind};
use vpnte_probes::speedtest::{self as probe, Hold};
use vpnte_tunnel::api::{CaptureKind, ProxyEndpoint, SessionEndpoints, TunStatus};
use vpnte_tunnel::fsm::{Transition, TunnelSnapshot, TunnelState};
use vpnte_tunnel::history::SessionMode;
use vpnte_tunnel::lifecycle::{ForeignVpn, SessionView};
use vpnte_ui::availability::{AvailabilityApi, RoutingVerdict, UrlVerdict};
use vpnte_ui::speedtest::{SpeedPath, SpeedPhase, SpeedProgress, SpeedTestApi};

use super::super::speed::{Facts, Next, changed, forward, next, server_switched};
use super::super::{Availability, Session, Shared, SpeedTest};
use crate::api_settings::test_support::{FakeTunnel, TempDir, backend};

/// Another VPN's tunnel as a test sets it (none by default).
#[derive(Default)]
struct FakeForeign(parking_lot::Mutex<Option<String>>);

impl ForeignVpn for FakeForeign {
    fn full_tunnel(&self) -> Option<String> {
        self.0.lock().clone()
    }
}

/// Both pages' shared state over a throw-away backend and a fake, idle tunnel.
fn shared(name: &str) -> (TempDir, Arc<FakeTunnel>, Arc<Shared>) {
    shared_with(name, Arc::default())
}

/// [`shared`] with `foreign` as the PC's other VPN.
fn shared_with(name: &str, foreign: Arc<FakeForeign>) -> (TempDir, Arc<FakeTunnel>, Arc<Shared>) {
    let dir = TempDir::new(name);
    let tunnel = FakeTunnel::new(false);
    let shared = Shared::start(backend(&dir, tunnel.clone()), foreign);
    (dir, tunnel, shared)
}

const PAGE: &str = "<html><head><title>Loop</title></head><body><p>a normal page with plenty of content</p></body></html>";

/// A loopback site: every request gets a small 200 page; the TCP stage only connects.
async fn site() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = if request.starts_with(b"HEAD") {
                    ""
                } else {
                    PAGE
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    PAGE.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn running(capture: CaptureKind) -> TunStatus {
    TunStatus {
        running: true,
        capture: Some(capture),
        profile_name: Some("Test".into()),
        ..TunStatus::default()
    }
}

/// AT-07-003, B-UA-5: with the tunnel off the native probe is the direct path; the result is
/// saved (normalised URL, no query) and pushed before the answer.
#[tokio::test]
async fn a_check_with_the_tunnel_off_is_saved_and_pushed_before_the_answer() {
    let (_dir, _tunnel, shared) = shared("tools-check");
    let api = Availability(shared.clone());
    let state = api.state();
    let addr = site().await;
    let check = api
        .check_url(
            format!("  http://{addr}/page?token=x "),
            CancellationToken::new(),
        )
        .await
        .expect("check");
    assert_eq!(check.url, format!("http://{addr}/page"));
    assert!(!check.tunnel_active && check.protected.is_none());
    let direct = check
        .direct
        .clone()
        .expect("the native path is the direct one");
    assert!(direct.measured && direct.available, "{direct:?}");
    assert_eq!(check.verdict, UrlVerdict::WorksBoth);
    assert_eq!(
        check.recommendation.key,
        "probes.availability.rec.reachableWithoutVpn"
    );
    let pushed = state.borrow().clone();
    assert!(!pushed.tunnel_running);
    assert_eq!(pushed.history.first(), Some(&check));
    assert_eq!(shared.url_checks.read(|d| d.history.len()), 1);
}

/// An unusable link is `Validation` before anything runs; a cancelled check saves nothing.
#[tokio::test]
async fn bad_or_cancelled_checks_save_nothing() {
    let (_dir, _tunnel, shared) = shared("tools-refused");
    let api = Availability(shared.clone());
    let err = api
        .check_url("ftp://example.test/".into(), CancellationToken::new())
        .await
        .expect_err("refused");
    assert_eq!(err.kind, ErrorKind::Validation);
    let addr = site().await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = api
        .check_url(format!("http://{addr}/"), cancel)
        .await
        .expect_err("cancelled");
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert_eq!(shared.url_checks.read(|d| d.history.len()), 0);
    assert!(api.state().borrow().history.is_empty());
}

/// «Очистить историю» empties the saved list and pushes it.
#[tokio::test]
async fn clearing_forgets_the_saved_checks() {
    let (_dir, _tunnel, shared) = shared("tools-clear");
    let api = Availability(shared.clone());
    let addr = site().await;
    api.check_url(format!("http://{addr}/"), CancellationToken::new())
        .await
        .expect("check");
    assert_eq!(api.state().borrow().history.len(), 1);
    api.clear_history().await.expect("cleared");
    assert!(api.state().borrow().history.is_empty());
    assert_eq!(shared.url_checks.read(|d| d.history.len()), 0);
}

/// Without a session the self-test answers "protection is off" without asking any echo.
#[tokio::test]
async fn the_routing_test_without_a_session_reports_the_tunnel_off() {
    let (_dir, _tunnel, shared) = shared("tools-routing");
    let report = Availability(shared)
        .routing_test(CancellationToken::new())
        .await
        .expect("report");
    assert_eq!(report.verdict, RoutingVerdict::TunnelOff);
    assert_eq!(report.message.key, "probes.routing.tunnelOff");
    assert_eq!((report.vpn_ip, report.direct_ip), (None, None));
}

/// The facts of an idle PC: no session, nothing held, no other VPN.
fn idle() -> Facts {
    Facts {
        session: Session::Off,
        open: false,
        state: TunnelState::Disconnected,
        transition: None,
        other_vpn: false,
    }
}

fn routed(facts: &Facts) -> vpnte_probes::speedtest::Via {
    match next(facts).expect("route") {
        Next::Run { via, .. } => via,
        Next::Held(hold) => panic!("held: {hold:?}"),
    }
}

/// p-speed-live: no needless refusal. The run takes the session's path: bound to the TUN in
/// Tunnel mode, through the engine's loopback inbound in Proxy mode (exit samples there too),
/// the line itself without a session (nothing to compare the exit with). Checked on the route
/// only: a real run would measure the Internet from this PC.
#[test]
fn the_speed_test_takes_the_session_path() {
    use vpnte_probes::public_ip::IpRoute;
    use vpnte_probes::speedtest::Via;
    assert_eq!(
        next(&idle()).expect("route"),
        Next::Run {
            via: Via::Direct,
            exit: None
        }
    );
    let tun = Facts {
        session: Session::Tun {
            direct: None,
            profile: Some("Test".into()),
        },
        open: true,
        state: TunnelState::Connected,
        ..idle()
    };
    let Next::Run { via, exit } = next(&tun).expect("route") else {
        panic!("held")
    };
    assert_eq!(via, Via::Tun(vpnte_winnet::adapters::TUN_V4.addr()));
    assert!(matches!(exit, Some(IpRoute::Tun { .. })));
    let proxy = Facts {
        session: Session::Proxy {
            proxy: Some(2080),
            direct: None,
        },
        ..tun.clone()
    };
    let Next::Run { via, exit } = next(&proxy).expect("route") else {
        panic!("held")
    };
    let url = reqwest::Url::parse("socks5h://127.0.0.1:2080").expect("url");
    assert_eq!(via, Via::Proxy(url));
    assert!(matches!(exit, Some(IpRoute::Loopback(l)) if l.port == 2080 && l.creds.is_none()));
    // An engine whose inbound is not published yet is a start in progress, not "no session".
    let unknown = Facts {
        session: Session::Proxy {
            proxy: None,
            direct: None,
        },
        ..tun
    };
    assert_eq!(next(&unknown).expect("route"), Next::Held(Hold::Connecting));
}

/// b1: a session the lifecycle still holds (a restart, the kill switch's pause), a connect in
/// flight, or a kill switch that keeps the internet closed is no "no session": the run never
/// goes direct then (around the kill switch); only an idle PC measures the line.
#[test]
fn a_held_state_never_runs_direct() {
    let paused = Facts {
        open: true,
        state: TunnelState::Blocked,
        transition: Some(Transition::Reconnecting),
        ..idle()
    };
    assert_eq!(next(&paused).expect("held"), Next::Held(Hold::Reconnecting));
    let restarting = Facts {
        open: true,
        state: TunnelState::Connected,
        ..idle()
    };
    assert_eq!(
        next(&restarting).expect("held"),
        Next::Held(Hold::Reconnecting)
    );
    let connecting = Facts {
        transition: Some(Transition::Connecting),
        ..idle()
    };
    assert_eq!(
        next(&connecting).expect("held"),
        Next::Held(Hold::Connecting)
    );
    for state in [TunnelState::Blocked, TunnelState::Unknown] {
        let kept = Facts { state, ..idle() };
        assert_eq!(next(&kept).expect("held"), Next::Held(Hold::Blocked));
    }
    let other = Facts {
        other_vpn: true,
        state: TunnelState::Blocked,
        ..idle()
    };
    assert_eq!(
        next(&other).expect("held"),
        Next::Held(Hold::Blocked),
        "never around a block"
    );
    assert_eq!(routed(&idle()), vpnte_probes::speedtest::Via::Direct);
}

/// The session flag follows the tunnel on both pages without a page action; the Speed test
/// page gets the path of its next run and the VPN server.
#[tokio::test]
async fn the_session_flag_is_pushed_to_both_pages() {
    let (_dir, tunnel, shared) = shared("tools-flag");
    let mut availability = Availability(shared.clone()).state();
    let mut speed = SpeedTest(shared).state();
    assert!(!availability.borrow().tunnel_running);
    assert_eq!(speed.borrow().path, SpeedPath::Direct);
    tunnel.status.send_replace(running(CaptureKind::Tun));
    let within = Duration::from_secs(5);
    tokio::time::timeout(within, availability.wait_for(|s| s.tunnel_running))
        .await
        .expect("availability pushed")
        .expect("open");
    tokio::time::timeout(within, speed.wait_for(|s| s.path == SpeedPath::Tunnel))
        .await
        .expect("speed pushed")
        .expect("open");
    assert_eq!(speed.borrow().profile.as_deref(), Some("Test"));
    tunnel.status.send_replace(TunStatus::default());
    tokio::time::timeout(within, speed.wait_for(|s| s.path == SpeedPath::Direct))
        .await
        .expect("stop pushed")
        .expect("open");
    assert_eq!(speed.borrow().profile, None);
}

/// The run's frames reach the page's own channel while it runs, its first one at once; the
/// probes' error frame does not; the last frame is copied even when it lands together with the
/// answer.
#[tokio::test]
async fn progress_is_forwarded_into_the_page_channel() {
    let (frames, seen) = watch::channel(probe::SpeedProgress::default());
    let (page, mut shown) = watch::channel(SpeedProgress::default());
    let (step, mut next) = tokio::sync::mpsc::unbounded_channel::<probe::SpeedProgress>();
    let work = async move {
        while let Some(frame) = next.recv().await {
            let complete = frame.phase == probe::SpeedPhase::Complete;
            frames.send_replace(frame);
            if complete {
                return AppResult::Ok(7);
            }
            tokio::task::yield_now().await;
        }
        AppResult::Ok(0)
    };
    let frame = |percent, phase| probe::SpeedProgress {
        percent,
        phase,
        ..probe::SpeedProgress::default()
    };
    let driver = tokio::spawn(async move {
        step.send(frame(30, probe::SpeedPhase::Download))
            .expect("send");
        tokio::time::sleep(Duration::from_millis(50)).await;
        step.send(frame(0, probe::SpeedPhase::Error)).expect("send");
        tokio::time::sleep(Duration::from_millis(50)).await;
        step.send(frame(100, probe::SpeedPhase::Complete))
            .expect("send");
    });
    let mut phases = Vec::new();
    let watcher = async {
        while shown.changed().await.is_ok() {
            let now = shown.borrow_and_update().clone();
            phases.push(now.phase);
            if now.phase == SpeedPhase::Complete {
                break;
            }
        }
    };
    let (answer, ()) = tokio::join!(forward(work, seen, &page), async {
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .expect("frames arrive");
    });
    driver.await.expect("driver");
    assert_eq!(answer.expect("answer"), 7);
    // The run's first frame (its path, a7) at once, then the run's own frames.
    assert_eq!(
        phases,
        [
            SpeedPhase::Latency,
            SpeedPhase::Download,
            SpeedPhase::Complete
        ]
    );
    assert_eq!(page.borrow().percent, 100);
}

fn session(profile: &str, generation: u64) -> Option<SessionView> {
    Some(SessionView {
        owner: Owner::Manual,
        profile_id: profile.into(),
        profile_name: "Test".into(),
        mode: SessionMode::Soft,
        generation: Some(generation),
        adaptive: AdaptiveMode::Baseline,
        started_at: 1,
        engine: None,
    })
}

/// B-ST-5: another server ends the run; an engine restart on the same server, a session that
/// ended or a closed channel do not.
#[tokio::test]
async fn only_another_server_counts_as_a_switch() {
    let short = Duration::from_millis(60);
    let (tx, rx) = watch::channel(session("a", 1));
    let mut switched = std::pin::pin!(server_switched(rx));
    tx.send_replace(session("a", 2));
    assert!(tokio::time::timeout(short, &mut switched).await.is_err());
    tx.send_replace(None);
    assert!(tokio::time::timeout(short, &mut switched).await.is_err());
    tx.send_replace(session("b", 3));
    tokio::time::timeout(Duration::from_secs(5), &mut switched)
        .await
        .expect("a new server ends the run");
    let (tx, rx) = watch::channel(session("a", 1));
    let quiet = server_switched(rx);
    drop(tx);
    assert!(tokio::time::timeout(short, quiet).await.is_err());
}

/// A loopback port nobody listens on (bound once, then released).
fn dead_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

/// NOADMIN §2: a Soft session whose mixed inbound is unknown cannot show the VPN exit, so the
/// self-test is inconclusive, never a leak. Never dial a reference through a stale session.
#[tokio::test]
async fn a_soft_session_without_its_inbound_is_inconclusive() {
    let (_dir, tunnel, shared) = shared("tools-soft-routing");
    tunnel.status.send_replace(TunStatus {
        session: Some(SessionEndpoints {
            clash_port: dead_port(),
            clash_secret: "0".repeat(32),
            direct: ProxyEndpoint {
                port: dead_port(),
                user: "fake-user".into(),
                pass: "fake-pass".into(),
            },
            probe: None,
            tun_luid: None,
            tun_alias: None,
            proxy_port: None,
            logs: Vec::new(),
        }),
        ..running(CaptureKind::Proxy)
    });
    let report = Availability(shared)
        .routing_test(CancellationToken::new())
        .await
        .expect("report");
    assert_eq!(report.verdict, RoutingVerdict::Inconclusive);
    assert_eq!(report.message.key, "app.maintenance.route.proxyUnknown");
    assert_eq!(report.vpn_ip, None);
    assert_eq!(report.direct_ip, None);
}

/// An excluded process is a bad witness even if the saved setting has changed.
#[tokio::test]
async fn an_excluded_observer_does_not_call_the_expected_direct_exit_a_leak() {
    let (_dir, tunnel, shared) = shared("tools-only-listed");
    tunnel.status.send_replace(TunStatus {
        listed_only: Some(true),
        ..running(CaptureKind::Tun)
    });
    let result = Availability(shared)
        .routing_test(CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.verdict, RoutingVerdict::Inconclusive);
    assert_eq!(result.message.key, "app.maintenance.route.listedOnly");
    assert_eq!(
        (result.direct_ip, result.vpn_ip, result.ru_ip),
        (None, None, None)
    );
}

/// p-uiperf: percent frames (20 in a second) reach the page paced: pushes at least 500 ms
/// apart, and the last frame (Complete) comes with the answer at once.
#[tokio::test(start_paused = true)]
async fn progress_frames_reach_the_page_paced() {
    let (frames, seen) = watch::channel(probe::SpeedProgress::default());
    let (page, mut shown) = watch::channel(SpeedProgress::default());
    let work = async move {
        for step in 1..=20u8 {
            frames.send_replace(probe::SpeedProgress {
                percent: step * 5,
                phase: probe::SpeedPhase::Download,
                ..probe::SpeedProgress::default()
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        frames.send_replace(probe::SpeedProgress {
            percent: 100,
            phase: probe::SpeedPhase::Complete,
            ..probe::SpeedProgress::default()
        });
        AppResult::Ok(7)
    };
    let start = tokio::time::Instant::now();
    let mut pushes = Vec::new();
    let watcher = async {
        while shown.changed().await.is_ok() {
            let now = shown.borrow_and_update().clone();
            pushes.push((start.elapsed(), now.phase));
            if now.phase == SpeedPhase::Complete {
                break;
            }
        }
    };
    let (answer, ()) = tokio::join!(forward(work, seen, &page), watcher);
    assert_eq!(answer.expect("answer"), 7);
    let (last, paced) = pushes.split_last().expect("pushes");
    assert_eq!(last.1, SpeedPhase::Complete, "{pushes:?}");
    assert_eq!(last.0, Duration::from_secs(1), "{pushes:?}");
    assert!((2..=3).contains(&paced.len()), "{pushes:?}");
    for pair in paced.windows(2) {
        assert!(
            pair[1].0 - pair[0].0 >= Duration::from_millis(500),
            "{pushes:?}"
        );
    }
}

/// p-uiperf: the results of a «check all» (20 in a second) reach both pages paced: the first at
/// once, the next projections at least 500 ms apart, the last one after the last result.
#[tokio::test(start_paused = true)]
async fn check_results_reach_the_pages_paced() {
    let (_status, status) = watch::channel(TunStatus::default());
    let (_snapshot, snapshot) = watch::channel(TunnelSnapshot::default());
    let (_session, session) = watch::channel(None);
    let (checks, checks_seen) = watch::channel(0u64);
    let (_tests, tests) = watch::channel(0u64);
    let stop = CancellationToken::new();
    let pushes = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = pushes.clone();
    let task = tokio::spawn(super::super::project::follow(
        status,
        snapshot,
        session,
        checks_seen,
        tests,
        stop.clone(),
        move || seen.lock().push(tokio::time::Instant::now()),
    ));
    let start = tokio::time::Instant::now();
    for _ in 0..20 {
        checks.send_modify(|revision| *revision += 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.cancel();
    task.await.expect("task");
    let pushes = pushes.lock().clone();
    assert_eq!(pushes.first().map(|t| *t - start), Some(Duration::ZERO));
    assert!((2..=4).contains(&pushes.len()), "{pushes:?}");
    for pair in pushes.windows(2) {
        assert!(
            pair[1] - pair[0] >= Duration::from_millis(500),
            "{pushes:?}"
        );
    }
    let last = pushes.last().map(|t| *t - start);
    assert!(last >= Some(Duration::from_millis(950)), "{last:?}");
}

/// Session publication is independent of changes to status and the FSM.
#[tokio::test(start_paused = true)]
async fn a_session_alone_pushes_and_releases_the_speed_test_hold() {
    let (_dir, tunnel, shared) = shared("tools-session-only");
    let mut speed = SpeedTest(shared).state();
    assert!(speed.borrow().hold.is_none());
    let within = Duration::from_secs(3);
    tunnel.session.send_replace(session("a", 1));
    tokio::time::timeout(
        within,
        speed.wait_for(|s| {
            s.hold
                .as_ref()
                .is_some_and(|m| m.key == "probes.speed.hold.reconnecting")
        }),
    )
    .await
    .expect("a held session was pushed")
    .expect("open");
    tunnel.session.send_replace(None);
    tokio::time::timeout(within, speed.wait_for(|s| s.hold.is_none()))
        .await
        .expect("releasing the session clears the hold")
        .expect("open");
}

/// b1: the page follows the connection state: a session the lifecycle holds while its engine
/// recovers turns the Start button off with its calm line; connected again, it is gone.
#[tokio::test]
async fn the_page_says_why_a_run_waits() {
    let (_dir, tunnel, shared) = shared("tools-held");
    let mut speed = SpeedTest(shared).state();
    assert_eq!(speed.borrow().hold, None);
    tunnel.session.send_replace(session("a", 1));
    tunnel.snapshot.send_replace(TunnelSnapshot {
        state: TunnelState::Blocked,
        transition: Some(Transition::Reconnecting),
        ..TunnelSnapshot::default()
    });
    let within = Duration::from_secs(5);
    let held = tokio::time::timeout(within, speed.wait_for(|s| s.hold.is_some()))
        .await
        .expect("pushed")
        .expect("open")
        .hold
        .clone();
    assert_eq!(
        held.map(|m| m.key),
        Some("probes.speed.hold.reconnecting".into())
    );
    tunnel.snapshot.send_replace(TunnelSnapshot {
        state: TunnelState::Connected,
        ..TunnelSnapshot::default()
    });
    tunnel.status.send_replace(running(CaptureKind::Tun));
    tokio::time::timeout(
        within,
        speed.wait_for(|s| s.hold.is_none() && s.path == SpeedPath::Tunnel),
    )
    .await
    .expect("cleared")
    .expect("open");
}

/// b6: with another VPN carrying the default route a run without our session measures that
/// VPN: the page says so before the run, and the run's path (the stored row's) says so after.
#[tokio::test]
async fn another_vpn_is_named_before_and_after() {
    let foreign = Arc::new(FakeForeign::default());
    *foreign.0.lock() = Some("Happ".into());
    let (_dir, tunnel, shared) = shared_with("tools-other-vpn", foreign.clone());
    let mut speed = SpeedTest(shared.clone()).state();
    shared.refresh_foreign().await;
    tokio::time::timeout(
        Duration::from_secs(5),
        speed.wait_for(|s| s.path == SpeedPath::OtherVpn),
    )
    .await
    .expect("pushed")
    .expect("open");
    let via = routed(&Facts::read(&shared, tunnel.as_ref()));
    assert_eq!(via.path(), probe::SpeedPath::OtherVpn);
    *foreign.0.lock() = None;
    shared.refresh_foreign().await;
    assert_eq!(speed.borrow().path, SpeedPath::Direct);
}

/// b4: the run ends when its path changes, not only when the server does: a session comes up
/// under a direct run (the same server as before), a run through the tunnel loses its engine
/// while the session stays open, another VPN takes the default route under a direct run. A
/// change that keeps the path does not end it.
#[tokio::test]
async fn a_run_ends_when_its_path_changes() {
    let short = Duration::from_millis(80);
    let within = Duration::from_secs(5);
    let (_dir, tunnel, shared) = shared("tools-path");
    let mut direct = std::pin::pin!(changed(&shared, tunnel.as_ref(), probe::SpeedPath::Direct));
    tunnel
        .status
        .send_modify(|s| s.profile_name = Some("Other".into()));
    assert!(
        tokio::time::timeout(short, &mut direct).await.is_err(),
        "same path"
    );
    tunnel.status.send_replace(running(CaptureKind::Tun));
    tokio::time::timeout(within, direct)
        .await
        .expect("a session came up");

    tunnel.session.send_replace(session("a", 1));
    let tun = changed(&shared, tunnel.as_ref(), probe::SpeedPath::Tunnel);
    tunnel.status.send_replace(TunStatus::default());
    tokio::time::timeout(within, tun)
        .await
        .expect("the engine went, the session stays");

    tunnel.session.send_replace(None);
    let direct = changed(&shared, tunnel.as_ref(), probe::SpeedPath::Direct);
    shared.other_vpn.send_replace(true);
    tokio::time::timeout(within, direct)
        .await
        .expect("another VPN took the route");
}

/// a7: the page gets the run's path at once, before the probes send anything.
#[tokio::test]
async fn the_page_gets_the_path_at_once() {
    let (_frames, seen) = watch::channel(probe::SpeedProgress {
        path: probe::SpeedPath::Tunnel,
        ..probe::SpeedProgress::default()
    });
    let (page, shown) = watch::channel(SpeedProgress::default());
    let work = async move { AppResult::Ok(shown.borrow().path) };
    let path = forward(work, seen, &page).await.expect("answer");
    assert_eq!(path, SpeedPath::Tunnel);
}
