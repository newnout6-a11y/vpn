//! Regression tests of the p-speed-live review (speedlive-a1..a6, b3, b5): a figure for a slow
//! flat line, the data a run used, the byte cap per direction, latency on a warm connection
//! only, no jitter from one sample, the short estimate, no spike in the first live frame.
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;

use super::super::rounds::{self, Bounds, Tally};
use super::super::testsrv::{Line, Request};
use super::*;

/// The production adaptation (window 1 s, steady 3 s) of a round with at most `max` streams.
fn production(max: usize) -> Adapt {
    Adapt {
        start: 4,
        step: 4,
        max,
        window: Duration::from_secs(1),
        measure: Duration::from_secs(3),
    }
}

fn ping_down_up(req: &Request) -> Reply {
    match req.target.split('?').next().unwrap_or_default() {
        "/ping" => Reply::Full(204, vec![], vec![]),
        "/down" => Reply::Stream {
            len: bytes_param(&req.target).unwrap_or(0),
            delay: None,
        },
        "/up" => Reply::Full(200, vec![], b"ok".to_vec()),
        _ => Reply::Full(404, vec![], vec![]),
    }
}

/// a1: a flat 1 Mbit/s line under the production window reaches its steady window at about 6 s
/// with well under 1 MiB moved: that is a figure (about 1 Mbit/s), not "too small".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flat_slow_line_gets_a_figure() {
    let line = Line {
        keep_alive: true,
        rate: Some(125_000),
        ..Line::default()
    };
    let server = Server::start_on(line, ping_down_up).await;
    let mut plan = plan(&server);
    plan.min_round_bytes = MIB;
    let round = Round {
        adapt: production(16),
        request_bytes: 8 * MIB,
        time_box: Duration::from_secs(12),
        byte_cap: 300 * MIB,
    };
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let target = target(&server, "Slow", "/down", true, false);
    let started = Instant::now();
    let measured = download_alone(&client, &target, &round, &plan, &dials)
        .await
        .expect("a figure");
    assert!((0.7..1.3).contains(&measured.mbps), "{measured:?}");
    assert!(!measured.estimate, "a steady window: {measured:?}");
    assert!(
        started.elapsed() < Duration::from_secs(11),
        "ended by its steady window"
    );
}

/// a2 / b3: «N МБ за тест» is everything the run moved: a round that failed after its server
/// answered still counts its bytes for the run, and an upload body counts once handed to the
/// connection, confirmed or not.
#[tokio::test]
async fn data_used_counts_failed_rounds_and_every_upload_byte_handed() {
    let route = |req: &Request| match req.target.split('?').next().unwrap_or_default() {
        // Stream 0 answers once, then fails: the round fails after 256 KiB.
        "/cut" if req.target.contains("stream=0.0") => Reply::Stream {
            len: bytes_param(&req.target).unwrap_or(0),
            delay: None,
        },
        "/cut" => Reply::Full(503, vec![], vec![]),
        // Takes the body, never confirms it.
        "/sink" => Reply::Hang,
        _ => ping_down_up(req),
    };
    let server = Server::start(route).await;
    let mut plan = plan(&server);
    plan.setup_timeout = Duration::from_millis(600);
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let tally = Arc::new(Tally::default());
    let down = Bounds {
        round: &plan.download_round,
        plan: &plan,
        dials: &dials,
        moved: &tally.down,
        report: &|_, _| {},
    };
    let cut = target(&server, "Cut", "/cut", true, false);
    let err = rounds::download_round(&client, &cut, &down)
        .await
        .expect_err("fails");
    assert_eq!(err, rounds::RoundError::Status(503));
    assert!(tally.down.load(Ordering::Relaxed) >= 256 * KIB, "{tally:?}");
    let up = Bounds {
        round: &plan.upload_round,
        moved: &tally.up,
        ..down
    };
    let payload = rounds::payload(64 * KIB);
    let err = rounds::upload_round(&client, &server.url("/sink"), &up, &payload, &tally)
        .await
        .expect_err("nothing confirmed");
    assert_eq!(err, rounds::RoundError::NoData);
    assert!(tally.up.load(Ordering::Relaxed) >= 64 * KIB, "{tally:?}");
}

/// a2: the byte cap holds per direction across the servers: a round after servers that already
/// moved most of it stops at what is left (an estimate then), not at a fresh cap of its own.
#[tokio::test]
async fn the_byte_cap_holds_across_servers() {
    let server = Server::start(ping_down_up).await;
    let plan = plan(&server);
    let round = Round {
        byte_cap: MIB,
        ..round(2, 2, 64, 1024)
    };
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let target = target(&server, "Loop", "/down", true, false);
    let moved = AtomicU64::new(MIB - 256 * KIB);
    let bounds = Bounds {
        round: &round,
        plan: &plan,
        dials: &dials,
        moved: &moved,
        report: &|_, _| {},
    };
    let measured = rounds::download_round(&client, &target, &bounds)
        .await
        .expect("a short figure");
    let total = moved.load(Ordering::Relaxed);
    assert!(total <= MIB + 4 * 64 * KIB, "{total}");
    assert!(measured.estimate, "{measured:?}");
}

/// a4: a sample that timed out took its connection with it; the next connection is warmed up
/// untimed, so no timed sample carries a handshake (here 300 ms against 30 ms answers).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_sample_is_followed_by_a_warm_up() {
    let line = Line {
        keep_alive: true,
        setup: Duration::from_millis(300),
        rtt: Duration::from_millis(30),
        ..Line::default()
    };
    let dials = direct_dials();
    let pings = Arc::new(Mutex::new(Vec::new()));
    let seen = pings.clone();
    let attempts = dials.clone();
    let route = move |req: &Request| {
        if req.target.starts_with("/ping") {
            let mut seen = seen.lock();
            seen.push(attempts.opened());
            if seen.len() == 3 {
                // The third request (the second timed one) never answers.
                return Reply::Hang;
            }
        }
        ping_down_up(req)
    };
    let server = Server::start_on(line, route).await;
    let mut plan = plan(&server);
    plan.latency_samples = 6;
    plan.latency_timeout = Duration::from_millis(800);
    plan.latency_budget = Duration::from_secs(10);
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let measured = Mutex::new(Vec::new());
    let (figures, _) = super::super::latency::latency(&client, &plan, &dials, &|_, sample| {
        if sample.is_some() {
            measured.lock().push(pings.lock().len());
        }
    })
    .await
    .expect("latency");
    assert!((30..150).contains(&figures.ms), "{figures:?}");
    assert!(figures.jitter_ms.is_some_and(|j| j < 60), "{figures:?}");

    // The pool may have opened a second connection on an earlier request. After the
    // timeout it can reuse that idle connection for warm-up rather than dial again.
    // Check every reported sample, not the total number of dials minus two.
    let seen = pings.lock().clone();
    assert_eq!(seen.len(), 8, "six attempts plus two warm-ups: {seen:?}");
    assert!(dials.opened() >= 2, "{seen:?}");
    let expected: Vec<usize> = [2, 5, 6, 7, 8]
        .into_iter()
        .filter(|&i| seen[i - 1] == seen[i - 2])
        .collect();
    assert_eq!(*measured.lock(), expected, "dials per request: {seen:?}");
    assert_eq!(usize::from(figures.samples), expected.len(), "{figures:?}");
}

/// b5: a single timed request gives a latency, no jitter (never a measured-looking 0), and the
/// stored row says how many requests stand behind the figure.
#[tokio::test]
async fn one_sample_has_no_jitter() {
    let server = Server::start(ping_down_up).await;
    let mut plan = plan(&server);
    plan.latency_samples = 1;
    let (tx, _rx) = watch::channel(SpeedProgress::default());
    let result = measure(&connection(), None, &plan, &tx, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!((result.jitter_ms, result.latency_samples), (None, Some(1)));
}

/// a6: no live rate in the round's first half second, and none above the line afterwards:
/// four 64 KiB upload confirmations within milliseconds read 17-70 Mbit/s on a 10 Mbit/s
/// uplink in the old first frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_live_frames_do_not_spike() {
    let line = Line {
        keep_alive: true,
        rate: Some(250_000),
        ..Line::default()
    };
    let server = Server::start_on(line, ping_down_up).await;
    let plan = plan(&server);
    let round = Round {
        adapt: production(4),
        request_bytes: 256 * KIB,
        time_box: Duration::from_secs(3),
        byte_cap: 64 * MIB,
    };
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let tally = Arc::new(Tally::default());
    let lives = Mutex::new(Vec::new());
    let report = |_: f64, live: Option<Live>| lives.lock().extend(live);
    let bounds = Bounds {
        round: &round,
        plan: &plan,
        dials: &dials,
        moved: &tally.up,
        report: &report,
    };
    let payload = rounds::payload(64 * KIB);
    rounds::upload_round(&client, &server.url("/up"), &bounds, &payload, &tally)
        .await
        .expect("upload");
    let lives = lives.into_inner();
    assert!(lives.len() > 3, "{lives:?}");
    for live in &lives {
        assert!(live.elapsed_ms >= 500, "{live:?}");
        assert!(live.bps <= 4_000_000, "2 Mbit/s line: {live:?}");
    }
}

/// A throughput response is not a ping. Even without a Content-Length, reject the
/// entire over-limit warm-up, then sample the ordinary small fallback instead.
#[tokio::test]
async fn oversized_latency_replies_fall_back_without_samples() {
    let server = Server::start(|req| match req.target.as_str() {
        "/large" => Reply::Stream {
            len: 64 * KIB + 1,
            delay: None,
        },
        "/chunked" => Reply::Chunked(64 * KIB + 1),
        _ => ping_down_up(req),
    })
    .await;
    let mut plan = plan(&server);
    plan.latency_urls = ["/large", "/chunked", "/ping"]
        .map(|path| server.url(path))
        .to_vec();
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let (stats, _) = super::super::latency::latency(&client, &plan, &dials, &|_, _| {})
        .await
        .expect("small fallback");
    assert!(stats.samples > 0);
    let requests = server.requests();
    assert_eq!(requests[0].target, "/large");
    assert_eq!(requests[1].target, "/chunked");
    assert!(requests.len() >= 4, "need a warm-up and a sample");
    assert!(requests[2..].iter().all(|r| r.target == "/ping"));
}

/// Exactly at the bound, the connection remains reusable (including chunked).
#[tokio::test]
async fn bounded_latency_replies_still_warm_the_connection() {
    for chunked in [false, true] {
        let server = Server::start(move |_| {
            if chunked {
                Reply::Chunked(64 * KIB)
            } else {
                Reply::Stream {
                    len: 64 * KIB,
                    delay: None,
                }
            }
        })
        .await;
        let plan = plan(&server);
        let dials = direct_dials();
        let client = client_for(&Via::Direct, &plan, &dials).unwrap();
        let (stats, _) = super::super::latency::latency(&client, &plan, &dials, &|_, _| {})
            .await
            .expect("response exactly at limit");
        assert!(stats.samples > 0);
        assert!(dials.opened() < server.requests().len() as u32);
    }
}

/// An upload endpoint returning a large page is not a valid tiny acknowledgement.
/// Treat the upload as unmeasured, but retain the download and latency.
#[tokio::test]
async fn oversized_upload_replies_do_not_discard_the_download() {
    for chunked in [false, true] {
        let server = Server::start(move |request| match request.target.as_str() {
            "/up" if chunked => Reply::Chunked(64 * KIB + 1),
            "/up" => Reply::Stream {
                len: 64 * KIB + 1,
                delay: None,
            },
            _ => ping_down_up(request),
        })
        .await;
        let mut plan = plan(&server);
        plan.download_round = round(1, 1, 64, 256);
        plan.upload_round = round(1, 1, 64, 256);
        let (tx, rx) = watch::channel(SpeedProgress::default());
        let result = measure(&connection(), None, &plan, &tx, &CancellationToken::new())
            .await
            .expect("latency and download");
        assert!(result.download_mbps > 0.0);
        assert!(result.latency_samples.is_some_and(|n| n > 0));
        assert_eq!(result.upload_mbps, None);
        assert_eq!(result.upload_streams, None);
        assert_eq!(rx.borrow().phase, SpeedPhase::Complete);
        let uploads = server
            .requests()
            .iter()
            .filter(|r| r.method == "POST")
            .count();
        assert_eq!(uploads, 1);
    }
}
