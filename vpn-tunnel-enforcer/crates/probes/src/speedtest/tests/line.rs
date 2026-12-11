//! The method against a simulated line (`testsrv::Line`): latency on a warm connection, the
//! steady rate on a throttled line with a long round trip, adaptive streams on a line whose
//! streams are window-limited. Timings run on a loaded desk PC: the bounds are generous.
use std::sync::atomic::Ordering;

use parking_lot::Mutex;

use super::super::testsrv::{Line, Request};
use super::*;

const MB: u64 = 1_000_000;

/// The routes of the line tests: a 204 ping, sized downloads, an upload sink.
fn route(req: &Request) -> Reply {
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

fn within(value: f64, expected: f64, share: f64) -> bool {
    (expected * (1.0 - share)..=expected * (1.0 + share)).contains(&value)
}

/// The handshake is left out: a connection that costs 400 ms to set up and answers in 60 ms
/// reads as about 60 ms, every sample on a warm connection (hyper may still race a second
/// connection against the first one's return to its pool on a loaded PC: that request is no
/// sample).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latency_leaves_the_handshake_out() {
    let line = Line {
        keep_alive: true,
        setup: Duration::from_millis(400),
        rtt: Duration::from_millis(60),
        ..Line::default()
    };
    let server = Server::start_on(line, route).await;
    let mut plan = plan(&server);
    plan.latency_samples = 6;
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let (figures, host) = super::super::latency::latency(&client, &plan, &dials, &|_, _| {})
        .await
        .unwrap();
    assert_eq!(host, "127.0.0.1");
    assert!((60..250).contains(&figures.ms), "{figures:?}");
    assert!(figures.jitter_ms.is_some_and(|j| j < 100), "{figures:?}");
    let connections = server.connections.load(Ordering::Relaxed);
    assert_eq!(
        connections,
        dials.opened() as usize,
        "the gate saw every connection"
    );
    assert_eq!(
        usize::from(figures.samples) + connections - 1,
        6,
        "{figures:?}: {connections} connections"
    );
}

/// A 16 Mbit/s line behind a 150 ms round trip with TCP-like slow start: both directions
/// report the line rate (the ramp-up left out), the latency is the round trip, and the frames
/// show what runs: the server, the live rate, bytes, streams and elapsed time, the download
/// figure while the upload runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_throttled_long_round_trip_reports_the_line_rate() {
    let line = Line {
        keep_alive: true,
        setup: Duration::from_millis(300),
        rtt: Duration::from_millis(150),
        rate: Some(2 * MB),
        max_window: None,
    };
    let server = Server::start_on(line, route).await;
    let mut plan = plan(&server);
    plan.download_round = Round {
        time_box: Duration::from_secs(6),
        ..round(4, 8, 4096, 64 * 1024)
    };
    plan.upload_round = Round {
        time_box: Duration::from_secs(6),
        ..round(4, 8, 1024, 64 * 1024)
    };
    let (tx, mut rx) = watch::channel(SpeedProgress::default());
    let frames = Arc::new(Mutex::new(Vec::new()));
    let collect = {
        let frames = frames.clone();
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                frames.lock().push(rx.borrow_and_update().clone());
            }
        })
    };
    let result = measure(&connection(), None, &plan, &tx, &CancellationToken::new())
        .await
        .unwrap();
    drop(tx);
    collect.await.unwrap();
    assert!(within(result.download_mbps, 16.0, 0.2), "{result:?}");
    assert!(within(result.upload_mbps.unwrap(), 16.0, 0.3), "{result:?}");
    assert!((150..300).contains(&result.latency_ms), "{result:?}");
    let frames = frames.lock();
    assert!(frames.iter().any(|f| f.phase == SpeedPhase::Latency
        && f.server.as_deref() == Some("127.0.0.1")
        && f.latency.is_some()));
    let live = frames
        .iter()
        .rev()
        .filter(|f| f.phase == SpeedPhase::Download && f.server.as_deref() == Some("Loop"))
        .find_map(|f| f.live)
        .expect("live download frames");
    assert!(
        live.bytes > MB && live.streams >= 4 && live.elapsed_ms > 500,
        "{live:?}"
    );
    assert!(within(live.bps as f64 / 1e6, 16.0, 0.35), "{live:?}");
    assert!(frames.iter().any(|f| f.phase == SpeedPhase::Upload
        && f.server.as_deref() == Some("LoopUp")
        && f.download_bps.is_some()
        && f.live.is_some()));
}

/// Streams held to a 32 KiB window over 80 ms cannot fill a 32 Mbit/s line: the round adds
/// streams while that lifts the rate and reports the line; the old fixed two streams reported
/// a fraction of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adaptive_streams_fill_a_window_limited_line() {
    let line = Line {
        keep_alive: true,
        setup: Duration::from_millis(100),
        rtt: Duration::from_millis(80),
        rate: Some(4 * MB),
        max_window: Some(32 * KIB),
    };
    let server = Server::start_on(line, route).await;
    let plan = plan(&server);
    let dials = direct_dials();
    let client = client_for(&Via::Direct, &plan, &dials).unwrap();
    let target = target(&server, "Loop", "/down", true, false);
    let adaptive = Round {
        time_box: Duration::from_secs(8),
        ..round(4, 16, 4096, 256 * 1024)
    };
    let measured = download_alone(&client, &target, &adaptive, &plan, &dials)
        .await
        .unwrap();
    assert!(measured.streams >= 12, "{measured:?}");
    assert!(within(measured.mbps, 32.0, 0.2), "{measured:?}");
    let fixed = Round {
        adapt: Adapt {
            start: 2,
            max: 2,
            ..adaptive.adapt
        },
        time_box: Duration::from_secs(2),
        ..adaptive
    };
    let two = download_alone(&client, &target, &fixed, &plan, &dials)
        .await
        .unwrap();
    assert!(
        two.mbps < measured.mbps * 0.5,
        "two streams {two:?} vs {measured:?}"
    );
}
